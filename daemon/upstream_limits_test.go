package daemon

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Clever/sphinx/config"
)

// responseDeadline is the longest a proxied call may stay open when the
// upstream does not finish. A fix bounds that wait with a 30s response-header
// timeout and a handler deadline; the extra seconds cover the local round trip.
const responseDeadline = 35 * time.Second

// maxConnsPerHost is the most connections the proxy may hold open to one
// upstream, including after a rate-limit bucket resets and admits another batch.
const maxConnsPerHost = 64

const clientAuthorization = "Bearer client"

// blockingClient has no deadline of its own. If a call returns, the proxy
// finished it. A client timeout would hide a proxy that waits forever.
func blockingClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
	}
}

func proxyConfig(handler, listen, host string, interval, max int) (config.Config, error) {
	raw := fmt.Sprintf(`
proxy:
  handler: %s
  host: %s
  listen: %s
storage:
  type: memory
limits:
  client:
    interval: %d
    max: %d
    keys:
      headers:
        names:
          - Authorization
    matches:
      paths:
        match_any:
          - ".*"
`, handler, host, listen, interval, max)
	return config.LoadAndValidateYaml([]byte(raw))
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func startProxy(t *testing.T, handler, upstreamHost string, interval, max int) string {
	t.Helper()
	listen := freeAddr(t)
	cfg, err := proxyConfig(handler, listen, upstreamHost, interval, max)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	go d.Start()
	waitListen(t, listen)
	return listen
}

func waitListen(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("proxy did not listen on %s", addr)
}

// upstream is a local HTTP server the proxy is pointed at. mode "ok" answers
// immediately. mode "hold" accepts the request and never sends a status line.
// mode "body" sends headers and one chunk, then never finishes the body.
type upstream struct {
	ln       net.Listener
	mode     string
	accepted int64
	active   int64
}

func startUpstream(t *testing.T, mode string) *upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &upstream{ln: ln, mode: mode}
	go u.serve()
	t.Cleanup(func() { ln.Close() })
	return u
}

func (u *upstream) url() string {
	return "http://" + u.ln.Addr().String()
}

func (u *upstream) counts() (accepted, active int64) {
	return atomic.LoadInt64(&u.accepted), atomic.LoadInt64(&u.active)
}

func (u *upstream) serve() {
	for {
		conn, err := u.ln.Accept()
		if err != nil {
			return
		}
		atomic.AddInt64(&u.accepted, 1)
		atomic.AddInt64(&u.active, 1)
		go u.handle(conn)
	}
}

func (u *upstream) handle(conn net.Conn) {
	defer atomic.AddInt64(&u.active, -1)
	defer conn.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for !bytes.Contains(buf, []byte("\r\n\r\n")) {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			return
		}
	}
	switch u.mode {
	case "ok":
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
	case "body":
		// Headers and one chunk, then silence. ResponseHeaderTimeout does not
		// cover the body; the handler deadline has to cancel this read.
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"))
		_ = conn.SetReadDeadline(time.Time{})
		_, _ = io.Copy(ioutil.Discard, conn)
	default:
		_ = conn.SetReadDeadline(time.Time{})
		_, _ = io.Copy(ioutil.Discard, conn)
	}
}

type callResult struct {
	status  int
	err     error
	bodyErr error
}

func proxyGet(client *http.Client, rawURL string) callResult {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return callResult{err: err}
	}
	req.Header.Set("Authorization", clientAuthorization)
	resp, err := client.Do(req)
	if err != nil {
		return callResult{err: err}
	}
	defer resp.Body.Close()
	_, bodyErr := io.Copy(ioutil.Discard, resp.Body)
	return callResult{status: resp.StatusCode, bodyErr: bodyErr}
}

func finishWithin(t *testing.T, bound time.Duration, fn func() callResult) callResult {
	t.Helper()
	done := make(chan callResult, 1)
	go func() { done <- fn() }()
	select {
	case got := <-done:
		return got
	case <-time.After(bound):
		t.Fatalf("proxy was still blocked after %s", bound)
		return callResult{}
	}
}

func TestFastUpstreamStillProxied(t *testing.T) {
	up := startUpstream(t, "ok")
	listen := startProxy(t, "http", up.url(), 60, 10)
	got := finishWithin(t, 5*time.Second, func() callResult {
		return proxyGet(blockingClient(), "http://"+listen+"/resource")
	})
	if got.err != nil {
		t.Fatal(got.err)
	}
	if got.status != http.StatusOK {
		t.Fatalf("status %d, want 200", got.status)
	}
	accepted, _ := up.counts()
	if accepted < 1 {
		t.Fatal("request never reached the upstream")
	}
}

func TestStalledUpstreamResponseIsBounded(t *testing.T) {
	for _, handler := range []string{"http", "httplogger"} {
		handler := handler
		t.Run(handler, func(t *testing.T) {
			t.Parallel()
			up := startUpstream(t, "hold")
			listen := startProxy(t, handler, up.url(), 60, 10)
			got := finishWithin(t, responseDeadline, func() callResult {
				return proxyGet(blockingClient(), "http://"+listen+"/slow")
			})
			accepted, active := up.counts()
			if accepted < 1 {
				t.Fatalf("handler %s: stalled request never reached the upstream (%v)", handler, got.err)
			}
			if got.err == nil && got.status < 500 {
				t.Fatalf("handler %s: upstream sent no status, proxy returned %d", handler, got.status)
			}
			waitActive(t, up, 2*time.Second)
			_, active = up.counts()
			if active != 0 {
				t.Fatalf("handler %s: proxy returned but left %d upstream connection(s) open", handler, active)
			}
		})
	}
}

func TestStalledUpstreamBodyIsBounded(t *testing.T) {
	for _, handler := range []string{"http", "httplogger"} {
		handler := handler
		t.Run(handler, func(t *testing.T) {
			t.Parallel()
			up := startUpstream(t, "body")
			listen := startProxy(t, handler, up.url(), 60, 10)
			got := finishWithin(t, responseDeadline, func() callResult {
				return proxyGet(blockingClient(), "http://"+listen+"/stream")
			})
			accepted, _ := up.counts()
			if accepted < 1 {
				t.Fatalf("handler %s: stream never reached the upstream (%v)", handler, got.err)
			}
			// A finished 200 with a clean body means the proxy treated an
			// unfinished stream as complete.
			if got.err == nil && got.bodyErr == nil && got.status == http.StatusOK {
				t.Fatalf("handler %s: upstream never finished the body, proxy returned a completed 200", handler)
			}
			waitActive(t, up, 2*time.Second)
			_, active := up.counts()
			if active != 0 {
				t.Fatalf("handler %s: proxy left %d upstream connection(s) open after the stream stalled", handler, active)
			}
		})
	}
}

func waitActive(t *testing.T, up *upstream, bound time.Duration) {
	t.Helper()
	deadline := time.Now().Add(bound)
	for time.Now().Before(deadline) {
		_, active := up.counts()
		if active == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func launchHeld(n int, client *http.Client, rawURL string) {
	for i := 0; i < n; i++ {
		go proxyGet(client, rawURL)
	}
}

func waitAccepted(t *testing.T, up *upstream, want int64, bound time.Duration) {
	t.Helper()
	deadline := time.Now().Add(bound)
	for time.Now().Before(deadline) {
		accepted, _ := up.counts()
		if accepted >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	accepted, active := up.counts()
	t.Fatalf("upstream accepted %d (active %d), want at least %d", accepted, active, want)
}

func TestUpstreamConnectionsCappedWhenRateLimitResets(t *testing.T) {
	t.Parallel()
	const (
		bucketMax = 40
		interval  = 15
		wave      = 40
	)
	up := startUpstream(t, "hold")
	listen := startProxy(t, "http", up.url(), interval, bucketMax)
	rawURL := "http://" + listen + "/slow"
	client := blockingClient()

	started := time.Now()
	launchHeld(wave, client, rawURL)
	waitAccepted(t, up, wave, 5*time.Second)

	// The bucket is full while those calls are outstanding. A further request
	// is rejected and must not open another upstream connection.
	before, _ := up.counts()
	rejected := finishWithin(t, 3*time.Second, func() callResult {
		c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		return proxyGet(c, rawURL)
	})
	if rejected.err != nil || rejected.status != 429 {
		t.Fatalf("full bucket: status %d err %v, want 429", rejected.status, rejected.err)
	}
	after, _ := up.counts()
	if after != before {
		t.Fatalf("429 response still dialed the upstream (%d -> %d)", before, after)
	}

	// The bucket interval is a timer. It refills while the first wave is held.
	remaining := time.Until(started.Add(time.Duration(interval)*time.Second + 500*time.Millisecond))
	if remaining > 0 {
		time.Sleep(remaining)
	}
	_, stillHeld := up.counts()
	if stillHeld < wave {
		t.Fatalf("first wave was released before the rate-limit interval elapsed; active %d", stillHeld)
	}

	launchHeld(wave, client, rawURL)
	deadline := time.Now().Add(5 * time.Second)
	var accepted, active int64
	stable := 0
	var last int64 = -1
	for time.Now().Before(deadline) {
		accepted, active = up.counts()
		if accepted > maxConnsPerHost || active > maxConnsPerHost {
			t.Fatalf("after the bucket reset, upstream connections grew without a cap: accepted %d active %d (max %d)",
				accepted, active, maxConnsPerHost)
		}
		if accepted == last {
			stable++
			if stable >= 15 && accepted > wave {
				return
			}
		} else {
			stable = 0
			last = accepted
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("second wave after the rate-limit reset did not stay capped: accepted %d active %d (want more than %d and at most %d)",
		accepted, active, wave, maxConnsPerHost)
}

func TestHTTPLoggerUpstreamConnectionsCapped(t *testing.T) {
	t.Parallel()
	const burst = 80
	up := startUpstream(t, "hold")
	// httplogger records the bucket and proxies every request, including when
	// the bucket is full. The transport cap is the only concurrency bound.
	listen := startProxy(t, "httplogger", up.url(), 60, 2)
	launchHeld(burst, blockingClient(), "http://"+listen+"/slow")

	deadline := time.Now().Add(5 * time.Second)
	var accepted, active int64
	stable := 0
	var last int64 = -1
	for time.Now().Before(deadline) {
		accepted, active = up.counts()
		if accepted > maxConnsPerHost || active > maxConnsPerHost {
			t.Fatalf("httplogger opened %d upstream connections (active %d); cap is %d",
				accepted, active, maxConnsPerHost)
		}
		if accepted == last {
			stable++
			if stable >= 15 && accepted == maxConnsPerHost {
				return
			}
		} else {
			stable = 0
			last = accepted
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("httplogger admitted %d upstream connections (active %d); want exactly the cap %d and no more",
		accepted, active, maxConnsPerHost)
}

// synSentTo counts IPv4 sockets in SYN_SENT toward ip:port. Linux prints the
// address in /proc/net/tcp as little-endian hex.
func synSentTo(ip net.IP, port int) (int, error) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, fmt.Errorf("not an ipv4 address")
	}
	needle := fmt.Sprintf("%02X%02X%02X%02X:%04X", v4[3], v4[2], v4[1], v4[0], port)
	data, err := ioutil.ReadFile("/proc/net/tcp")
	if err != nil {
		return 0, err
	}
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if strings.EqualFold(fields[2], needle) && fields[3] == "02" {
			count++
		}
	}
	return count, nil
}

func TestCanceledRequestAbortsUpstreamDial(t *testing.T) {
	t.Parallel()
	const blackhole = "192.0.2.1:81"
	base, err := synSentTo(net.ParseIP("192.0.2.1"), 81)
	if err != nil {
		t.Fatal(err)
	}
	listen := startProxy(t, "http", "http://"+blackhole, 60, 10)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+listen+"/slow", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", clientAuthorization)
	done := make(chan error, 1)
	go func() {
		_, err := blockingClient().Do(req)
		done <- err
	}()

	seen := false
	watch := time.Now().Add(5 * time.Second)
	for time.Now().Before(watch) {
		n, err := synSentTo(net.ParseIP("192.0.2.1"), 81)
		if err != nil {
			t.Fatal(err)
		}
		if n > base {
			seen = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !seen {
		t.Fatal("proxy never dialed the upstream; cannot observe whether cancel aborts the dial")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("client cancel did not unblock the proxy handler")
	}

	// Dialer.Timeout is 30s. A dial that ignores the request context is still
	// in SYN_SENT well after the client has gone. DialContext returns on cancel.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		n, err := synSentTo(net.ParseIP("192.0.2.1"), 81)
		if err != nil {
			t.Fatal(err)
		}
		if n <= base {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	n, _ := synSentTo(net.ParseIP("192.0.2.1"), 81)
	t.Fatalf("canceled request left the upstream dial running (%d SYN_SENT, baseline %d)", n, base)
}
