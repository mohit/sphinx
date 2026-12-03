package handlers

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Clever/sphinx/config"
	"github.com/Clever/sphinx/ratelimiter"
	"github.com/garyburd/redigo/redis"
)

// These tests are the spec for the Redis rate-limit race. They fail while a
// matching request can pass the capacity check and still be proxied because
// the store reads the counter and increments it as two separate commands.
// They pass once every shared Sphinx instance applies that check and increment
// as one Redis operation, including when the key has expired and a new window
// starts, and including when another request has already used part of the bucket.

const (
	redisChildEnv   = "SPHINX_RL_CHILD"
	redisChildBurst = 30
	redisChildren   = 2
)

type redisLimitHarness struct {
	handler http.Handler
}

type proxyMarkKey struct{}

func newRedisLimitHarness(t *testing.T, addr, limitName string, max, interval int) redisLimitHarness {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf(`
proxy:
  handler: http
  host: http://upstream.example
  listen: :6634
storage:
  type: redis
  host: %q
  port: %q
limits:
  %s:
    interval: %d
    max: %d
    keys:
      headers:
        names:
          - Authorization
      ip: ""
    matches:
      headers:
        match_any:
          - name: Authorization
            match: "Bearer.*"
      paths:
        match_any:
          - "/special/resources/.*"
`, host, port, limitName, interval, max)
	cfg, err := config.LoadAndValidateYaml([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := ratelimiter.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mark, ok := r.Context().Value(proxyMarkKey{}).(*int32); ok {
			atomic.StoreInt32(mark, 1)
		}
		w.WriteHeader(http.StatusOK)
	})
	return redisLimitHarness{handler: NewHTTPLimiter(limiter, proxy, false)}
}

func (h redisLimitHarness) roundTrip(remote, auth string) (status int, proxied bool) {
	mark := int32(0)
	req := httptest.NewRequest(http.MethodGet, "http://sphinx.example/special/resources/item", nil)
	req.RemoteAddr = remote
	req.Header.Set("Authorization", auth)
	req = req.WithContext(context.WithValue(req.Context(), proxyMarkKey{}, &mark))
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec.Code, atomic.LoadInt32(&mark) == 1
}

type burstCount struct {
	proxied int
	refused int
	leaked  int
	errors  int
}

func (h redisLimitHarness) burst(remote, auth string, n int, start <-chan struct{}) burstCount {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var count burstCount
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			<-start
			status, proxied := h.roundTrip(remote, auth)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case status == http.StatusOK && proxied:
				count.proxied++
			case status == StatusTooManyRequests && !proxied:
				count.refused++
			case status == StatusTooManyRequests && proxied:
				count.leaked++
			default:
				count.errors++
			}
		}()
	}
	wg.Wait()
	return count
}

func startRedis(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("redis-server"); err != nil {
		t.Fatalf("redis-server is required to run this test: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	dir, err := ioutil.TempDir("", "sphinx-redis-")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("redis-server",
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--protected-mode", "yes",
		"--save", "",
		"--appendonly", "no",
		"--dir", dir,
		"--dbfilename", "dump.rdb",
		"--daemonize", "no",
		"--loglevel", "warning",
	)
	var logs strings.Builder
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		os.RemoveAll(dir)
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		os.RemoveAll(dir)
	})

	deadline := time.Now().Add(5 * time.Second)
	var pingErr error
	for time.Now().Before(deadline) {
		conn, err := redis.Dial("tcp", addr)
		if err != nil {
			pingErr = err
			time.Sleep(20 * time.Millisecond)
			continue
		}
		_, pingErr = conn.Do("PING")
		conn.Close()
		if pingErr == nil {
			return addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("redis at %s did not answer PING: %v\n%s", addr, pingErr, logs.String())
	return ""
}

func redisDo(t *testing.T, addr, command string, args ...interface{}) interface{} {
	t.Helper()
	conn, err := redis.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	reply, err := conn.Do(command, args...)
	if err != nil {
		t.Fatalf("%s: %v", command, err)
	}
	return reply
}

func waitForBucketExpiry(t *testing.T, addr string) {
	t.Helper()
	keys, err := redis.Strings(redisDo(t, addr, "KEYS", "*"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected one rate-limit key before expiry, found %v", keys)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ttl, err := redis.Int(redisDo(t, addr, "PTTL", keys[0]), nil)
		if err != nil {
			t.Fatal(err)
		}
		if ttl < 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("rate-limit key did not expire; a later burst cannot be checked against a fresh window")
}

func listenBarrier(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func releaseBarrier(ln net.Listener, n int) error {
	conns := make([]net.Conn, 0, n)
	deadline := time.Now().Add(10 * time.Second)
	_ = ln.(*net.TCPListener).SetDeadline(deadline)
	for i := 0; i < n; i++ {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		_ = conn.SetDeadline(deadline)
		buf := make([]byte, len("ready\n"))
		if _, err := io.ReadFull(conn, buf); err != nil {
			conn.Close()
			return err
		}
		if string(buf) != "ready\n" {
			conn.Close()
			return fmt.Errorf("barrier ready byte was %q", buf)
		}
		conns = append(conns, conn)
	}
	for _, conn := range conns {
		_, err := conn.Write([]byte("go\n"))
		conn.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func waitBarrier(addr string) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("ready\n")); err != nil {
		return err
	}
	buf := make([]byte, len("go\n"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if string(buf) != "go\n" {
		return fmt.Errorf("barrier go byte was %q", buf)
	}
	return nil
}

func childConfig() (addr, limitName, remote, auth string, max, interval int) {
	addr = os.Getenv("SPHINX_RL_ADDR")
	limitName = os.Getenv("SPHINX_RL_LIMIT")
	remote = os.Getenv("SPHINX_RL_REMOTE")
	auth = os.Getenv("SPHINX_RL_AUTH")
	max, _ = strconv.Atoi(os.Getenv("SPHINX_RL_MAX"))
	interval, _ = strconv.Atoi(os.Getenv("SPHINX_RL_INTERVAL"))
	return
}

func runRedisChild(t *testing.T) {
	addr, limitName, remote, auth, max, interval := childConfig()
	if addr == "" || limitName == "" || remote == "" || auth == "" || max < 1 || interval < 1 {
		t.Fatal("child is missing rate-limit configuration")
	}
	h := newRedisLimitHarness(t, addr, limitName, max, interval)
	if err := waitBarrier(os.Getenv("SPHINX_RL_BARRIER")); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	close(start)
	count := h.burst(remote, auth, redisChildBurst, start)
	result := fmt.Sprintf("%d %d %d\n", count.proxied, count.leaked, count.errors)
	if err := ioutil.WriteFile(os.Getenv("SPHINX_RL_RESULT"), []byte(result), 0600); err != nil {
		t.Fatal(err)
	}
}

func spawnRedisChild(t *testing.T, testName string, env []string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^"+testName+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), env...)
	output := &bytes.Buffer{}
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, output
}

func readChildCount(t *testing.T, path string) (proxied, leaked, errors int) {
	t.Helper()
	raw, err := ioutil.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fscan(bufio.NewReader(strings.NewReader(string(raw))), &proxied, &leaked, &errors); err != nil {
		t.Fatalf("child result %q: %v", raw, err)
	}
	return
}

// crossProcessBurst runs several processes that do not share an in-process lock.
// Each process has its own rate limiter and Redis pool, aimed at one bucket.
func crossProcessBurst(t *testing.T, testName, addr, limitName, remote, auth string, max, interval int) burstCount {
	t.Helper()
	ln := listenBarrier(t)
	released := make(chan error, 1)
	go func() {
		released <- releaseBarrier(ln, redisChildren)
	}()

	cmds := make([]*exec.Cmd, redisChildren)
	outputs := make([]*bytes.Buffer, redisChildren)
	results := make([]string, redisChildren)
	for i := 0; i < redisChildren; i++ {
		f, err := ioutil.TempFile("", "sphinx-rl-result-")
		if err != nil {
			t.Fatal(err)
		}
		path := f.Name()
		results[i] = path
		f.Close()
		defer os.Remove(path)
		cmds[i], outputs[i] = spawnRedisChild(t, testName, []string{
			redisChildEnv + "=1",
			"SPHINX_RL_ADDR=" + addr,
			"SPHINX_RL_LIMIT=" + limitName,
			"SPHINX_RL_REMOTE=" + remote,
			"SPHINX_RL_AUTH=" + auth,
			fmt.Sprintf("SPHINX_RL_MAX=%d", max),
			fmt.Sprintf("SPHINX_RL_INTERVAL=%d", interval),
			"SPHINX_RL_BARRIER=" + ln.Addr().String(),
			"SPHINX_RL_RESULT=" + results[i],
		})
	}

	if err := <-released; err != nil {
		t.Fatal(err)
	}
	var total burstCount
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("child %d: %v\n%s", i, err, outputs[i].String())
		}
		proxied, leaked, errors := readChildCount(t, results[i])
		total.proxied += proxied
		total.leaked += leaked
		total.errors += errors
	}
	return total
}

func requireWithinCapacity(t *testing.T, count burstCount, allowed int) {
	t.Helper()
	if count.errors != 0 {
		t.Fatalf("requests failed before the rate limit decision: %+v", count)
	}
	if count.leaked != 0 {
		t.Fatalf("upstream was called for %d requests that were then refused", count.leaked)
	}
	// Equality, not a ceiling: refusing every request also stays under the
	// maximum, and the store is supposed to allow requests that still fit.
	if count.proxied != allowed {
		t.Fatalf("proxied %d requests, capacity allows %d", count.proxied, allowed)
	}
}

func flushRedis(t *testing.T, addr string) {
	t.Helper()
	redisDo(t, addr, "FLUSHDB")
}

func presetBucket(t *testing.T, h redisLimitHarness, remote, auth string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		status, proxied := h.roundTrip(remote, auth)
		if status != http.StatusOK || !proxied {
			t.Fatalf("setup request %d was not proxied (status %d, proxied %v)", i, status, proxied)
		}
	}
}

func TestRedisConcurrentBurstStaysWithinCapacity(t *testing.T) {
	if os.Getenv(redisChildEnv) == "1" {
		runRedisChild(t)
		return
	}
	addr := startRedis(t)
	const (
		limitName = "sample-limit"
		auth      = "Bearer client-token"
		max       = 3
		interval  = 30
		attempts  = 4
	)
	for attempt := 0; attempt < attempts; attempt++ {
		remote := fmt.Sprintf("203.0.113.%d:5000", 10+attempt)
		fresh := crossProcessBurst(t, "TestRedisConcurrentBurstStaysWithinCapacity", addr, limitName, remote, auth, max, interval)
		requireWithinCapacity(t, fresh, max)
	}
}

func TestRedisConcurrentBurstWithOneSlotLeftStaysWithinCapacity(t *testing.T) {
	if os.Getenv(redisChildEnv) == "1" {
		runRedisChild(t)
		return
	}
	addr := startRedis(t)
	const (
		limitName = "sample-limit"
		auth      = "Bearer client-token"
		max       = 3
		interval  = 30
		// One overlapping read of a single spare slot is timing-sensitive, so
		// repeat it. Any attempt that proxies more than the spare slot fails.
		attempts = 8
	)
	h := newRedisLimitHarness(t, addr, limitName, max, interval)
	for attempt := 0; attempt < attempts; attempt++ {
		remote := fmt.Sprintf("203.0.113.%d:5000", 40+attempt)
		// The bucket is already one request under its maximum. Each overlapping
		// request can observe that spare slot before any of them increments it.
		presetBucket(t, h, remote, auth, max-1)
		partial := crossProcessBurst(t, "TestRedisConcurrentBurstWithOneSlotLeftStaysWithinCapacity", addr, limitName, remote, auth, max, interval)
		requireWithinCapacity(t, partial, 1)
	}
}

func TestRedisConcurrentBurstAfterExpiryStaysWithinCapacity(t *testing.T) {
	if os.Getenv(redisChildEnv) == "1" {
		runRedisChild(t)
		return
	}
	addr := startRedis(t)
	const (
		limitName = "sample-limit"
		auth      = "Bearer client-token"
		max       = 3
		interval  = 1
		attempts  = 2
	)
	h := newRedisLimitHarness(t, addr, limitName, max, interval)
	for attempt := 0; attempt < attempts; attempt++ {
		flushRedis(t, addr)
		remote := fmt.Sprintf("203.0.113.%d:5000", 80+attempt)
		presetBucket(t, h, remote, auth, max)
		waitForBucketExpiry(t, addr)
		again := crossProcessBurst(t, "TestRedisConcurrentBurstAfterExpiryStaysWithinCapacity", addr, limitName, remote, auth, max, interval)
		requireWithinCapacity(t, again, max)
	}
}
