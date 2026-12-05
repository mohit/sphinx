package handlers

import (
	"fmt"
	"io/ioutil"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Clever/sphinx/config"
	"github.com/Clever/sphinx/ratelimiter"
	"github.com/garyburd/redigo/redis"
)

// redisTestPasswordPlaceholder is a stand-in credential for tests. It is not a secret.
const redisTestPasswordPlaceholder = "placeholder-not-a-secret"

// These tests are the spec for Redis bucket storage authentication.
// They fail while Sphinx opens Redis with only a host and port.
//
// storage.password must be required for storage type redis and must be sent
// to the server as AUTH. An unauthenticated client must not be able to delete
// bucket keys or overwrite their counters. Header, IP, and global limits all
// use that same store through limit.Add; the HTTP limiter below is the path
// that turns those counters into proxied responses or 429s. daemon.LoadConfig
// and the httplogger handler call the same ratelimiter.New store and are not
// exercised separately.

func TestPackagedRedisConfigRequiresCredential(t *testing.T) {
	data, err := ioutil.ReadFile("../deb/sphinx/etc/sphinx/sphinx.yaml")
	if err != nil {
		t.Fatalf("read packaged config: %v", err)
	}
	_, err = config.LoadAndValidateYaml(data)
	if err == nil {
		t.Fatal("packaged redis storage was accepted without a credential")
	}
	if !missingRedisCredential(err) {
		t.Fatalf("packaged redis config rejected for a non-credential reason: %v", err)
	}
}

func TestValidateRedisStorageRequiresCredential(t *testing.T) {
	_, err := config.LoadAndValidateYaml([]byte(redisLimitConfig("127.0.0.1", 1, "")))
	if err == nil {
		t.Fatal("redis storage with host and port and no password was accepted")
	}
	if !missingRedisCredential(err) {
		t.Fatalf("redis storage rejected for a non-credential reason: %v", err)
	}
}

func TestUnauthenticatedRedisClientCannotResetOrExhaustQuota(t *testing.T) {
	addr, stop := startRedis(t, "")
	defer stop()

	cfg, err := config.LoadAndValidateYaml([]byte(redisLimitConfig("127.0.0.1", portOf(t, addr), "")))
	if err != nil {
		if missingRedisCredential(err) {
			return
		}
		t.Fatalf("config rejected for a non-credential reason: %v", err)
	}
	limiter, err := ratelimiter.New(cfg)
	if err != nil {
		if missingRedisCredential(err) {
			return
		}
		t.Fatalf("ratelimiter.New failed: %v", err)
	}

	handler, hits := newLimiter(limiter)
	remote := "198.51.100.10:443"

	code, remaining := doLimited(handler, remote)
	if code != http.StatusOK || remaining != 4 || *hits != 1 {
		t.Fatalf("first request code=%d remaining=%d proxied=%d, want 200, 4, proxied once", code, remaining, *hits)
	}

	deleted := mutateBuckets(t, addr, "DEL")
	code, remaining = doLimited(handler, remote)
	if deleted {
		t.Errorf("unauthenticated client deleted bucket keys")
	}
	if code != http.StatusOK || remaining != 3 || *hits != 2 {
		t.Errorf("after unauthenticated DEL, code=%d remaining=%d proxied=%d, want 200, 3, proxied twice", code, remaining, *hits)
	}

	overwritten := mutateBuckets(t, addr, "SET")
	code, remaining = doLimited(handler, remote)
	if overwritten {
		t.Errorf("unauthenticated client overwrote bucket counters")
	}
	if code != http.StatusOK || remaining != 2 || *hits != 3 {
		t.Errorf("after unauthenticated SET, code=%d remaining=%d proxied=%d, want 200, 2, proxied three times", code, remaining, *hits)
	}
}

func TestRedisPasswordIsUsedAndBlocksUnauthenticatedClients(t *testing.T) {
	addr, stop := startRedis(t, redisTestPasswordPlaceholder)
	defer stop()

	cfg, err := config.LoadAndValidateYaml([]byte(redisLimitConfig("127.0.0.1", portOf(t, addr), redisTestPasswordPlaceholder)))
	if err != nil {
		t.Fatalf("config with storage.password was rejected: %v", err)
	}
	limiter, err := ratelimiter.New(cfg)
	if err != nil {
		t.Fatalf("ratelimiter.New did not authenticate to Redis: %v", err)
	}

	handler, hits := newLimiter(limiter)
	remote := "198.51.100.20:443"

	code, remaining := doLimited(handler, remote)
	if code != http.StatusOK || remaining != 4 || *hits != 1 {
		t.Fatalf("authenticated setup request code=%d remaining=%d proxied=%d, want 200, 4, proxied once", code, remaining, *hits)
	}

	if mutateBuckets(t, addr, "DEL") {
		t.Fatal("unauthenticated client deleted bucket keys on a password-protected Redis")
	}
	code, remaining = doLimited(handler, remote)
	if code != http.StatusOK || remaining != 3 || *hits != 2 {
		t.Fatalf("after rejected DEL, code=%d remaining=%d proxied=%d, want 200, 3, proxied twice", code, remaining, *hits)
	}

	if mutateBuckets(t, addr, "SET") {
		t.Fatal("unauthenticated client overwrote bucket counters on a password-protected Redis")
	}
	code, remaining = doLimited(handler, remote)
	if code != http.StatusOK || remaining != 2 || *hits != 3 {
		t.Fatalf("after rejected SET, code=%d remaining=%d proxied=%d, want 200, 2, proxied three times", code, remaining, *hits)
	}
}

func redisLimitConfig(host string, port int, password string) string {
	passwordLine := ""
	if password != "" {
		passwordLine = fmt.Sprintf("  password: %s\n", password)
	}
	return fmt.Sprintf(`
proxy:
  handler: http
  host: http://example.test
  listen: :6634
storage:
  type: redis
  host: %s
  port: %d
%s
limits:
  client-quota:
    interval: 60
    max: 5
    keys:
      ip: ""
    matches:
      paths:
        match_any:
          - "/limited"
`, host, port, passwordLine)
}

func newLimiter(limiter ratelimiter.RateLimiter) (http.Handler, *int) {
	hits := 0
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	})
	return NewHTTPLimiter(limiter, proxy, false), &hits
}

func doLimited(handler http.Handler, remote string) (int, int) {
	req := httptest.NewRequest(http.MethodGet, "http://sphinx.test/limited", nil)
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	remaining, _ := strconv.Atoi(rec.Header().Get("X-Ratelimit-Remaining"))
	return rec.Code, remaining
}

// mutateBuckets acts as a second Redis client that never sends AUTH.
// DEL removes every key. SET writes a counter above the configured max.
// It returns whether the server accepted the write.
func mutateBuckets(t *testing.T, addr string, op string) bool {
	t.Helper()
	conn, err := redis.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("attacker dial: %v", err)
	}
	defer conn.Close()

	keys, err := redis.Strings(conn.Do("KEYS", "*"))
	if err != nil {
		if redisDenied(err) {
			return false
		}
		t.Fatalf("attacker KEYS: %v", err)
	}
	if len(keys) == 0 {
		t.Fatal("no bucket keys stored in Redis")
	}
	for _, key := range keys {
		var reply interface{}
		var cmdErr error
		switch op {
		case "DEL":
			reply, cmdErr = conn.Do("DEL", key)
		case "SET":
			reply, cmdErr = conn.Do("SET", key, 100)
		default:
			t.Fatalf("unknown mutation %s", op)
		}
		if cmdErr != nil {
			if redisDenied(cmdErr) {
				return false
			}
			t.Fatalf("attacker %s: %v", op, cmdErr)
		}
		if reply == nil {
			t.Fatalf("attacker %s on %s returned nil", op, key)
		}
	}
	return true
}

func startRedis(t *testing.T, password string) (string, func()) {
	t.Helper()
	if _, err := exec.LookPath("redis-server"); err != nil {
		t.Fatalf("redis-server is required: %v", err)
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
	args := []string{
		"--bind", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--protected-mode", "yes",
		"--save", "",
		"--appendonly", "no",
		"--dir", dir,
		"--dbfilename", "dump.rdb",
		"--daemonize", "no",
		"--loglevel", "warning",
		"--pidfile", dir + "/redis.pid",
	}
	if password != "" {
		args = append(args, "--requirepass", password)
	}
	cmd := exec.Command("redis-server", args...)
	cmd.Stdout = &strings.Builder{}
	stderr := &strings.Builder{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		os.RemoveAll(dir)
		t.Fatalf("start redis: %v", err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	stop := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		os.RemoveAll(dir)
	}

	deadline := time.Now().Add(5 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		conn, err := redis.Dial("tcp", addr)
		if err != nil {
			last = err
			time.Sleep(30 * time.Millisecond)
			continue
		}
		if password != "" {
			if _, err = conn.Do("AUTH", password); err != nil {
				last = err
				conn.Close()
				time.Sleep(30 * time.Millisecond)
				continue
			}
		}
		_, last = conn.Do("PING")
		conn.Close()
		if last == nil {
			return addr, stop
		}
		time.Sleep(30 * time.Millisecond)
	}
	stop()
	t.Fatalf("redis at %s did not become ready: %v\n%s", addr, last, stderr.String())
	return "", func() {}
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func missingRedisCredential(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "connection refused") || strings.Contains(msg, "connect: ") {
		return false
	}
	return strings.Contains(msg, "password") ||
		strings.Contains(msg, "credential") ||
		strings.Contains(msg, "authenticat")
}

func redisDenied(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "noauth") ||
		strings.Contains(msg, "wrongpass") ||
		strings.Contains(msg, "noperm") ||
		strings.Contains(msg, "authentication required")
}
