package daemon

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Clever/sphinx/config"
)

// These tests are the spec for the proxy listener and the health-check
// listener. They fail while either listener accepts a stalled client and
// keeps the socket, because the servers are built without read, write, or
// idle deadlines and without a cap on accepted connections.
//
// A fix must make every test pass without changing the tests. The accepted
// socket must be gone within maxConnectionHold. net/http waits about half
// a second after it half-closes a connection before the socket disappears,
// so each of ReadHeaderTimeout, ReadTimeout, WriteTimeout, and IdleTimeout
// needs to be short enough to leave that room (five seconds does). Also
// refuse further accepts once maxHeldIncomplete connections are already
// held. The same rules apply to both listeners. The httplogger handler is
// not started here; it is served by the same proxy listener as the http
// handler.

const (
	// maxConnectionHold is the longest either listener may keep a
	// connection that is not making progress.
	maxConnectionHold = 8 * time.Second

	// maxHeldIncomplete is the most simultaneously accepted connections
	// a listener may hold for one burst of unfinished requests.
	maxHeldIncomplete = 64

	// burstIncomplete is how many unfinished connections the cap test opens.
	// It is larger than maxHeldIncomplete so a listener with no cap fails.
	burstIncomplete = 96
)

type sphinxFixture struct {
	proxyAddr  string
	healthAddr string
	proxyPort  int
	healthPort int
	hits       *int32
	client     *http.Client
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func startSphinx(t *testing.T) *sphinxFixture {
	t.Helper()
	upPort := freePort(t)
	proxyPort := freePort(t)
	healthPort := freePort(t)

	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/healthyroute", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("healthy"))
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		buf := bytes.Repeat([]byte("S"), 32*1024)
		flusher, _ := w.(http.Flusher)
		for {
			if _, err := w.Write(buf); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	})
	upstream, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", upPort))
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
	}
	go func() { _ = http.Serve(upstream, mux) }()

	conf, err := config.New("../example.yaml")
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	conf.Proxy.Handler = "http"
	conf.Proxy.Host = fmt.Sprintf("http://127.0.0.1:%d", upPort)
	conf.Proxy.Listen = fmt.Sprintf("127.0.0.1:%d", proxyPort)
	conf.HealthCheck.Enabled = true
	conf.HealthCheck.Port = strconv.Itoa(healthPort)
	conf.HealthCheck.Endpoint = "/health/check"

	sphinxd, err := New(conf)
	if err != nil {
		t.Fatalf("new daemon: %v", err)
	}
	go sphinxd.Start()

	f := &sphinxFixture{
		proxyAddr:  fmt.Sprintf("127.0.0.1:%d", proxyPort),
		healthAddr: fmt.Sprintf("127.0.0.1:%d", healthPort),
		proxyPort:  proxyPort,
		healthPort: healthPort,
		hits:       &hits,
		client: &http.Client{
			Timeout: 2 * time.Second,
			Transport: &http.Transport{
				DisableKeepAlives: true,
			},
		},
	}
	if err := waitFor(f.client, "http://"+f.proxyAddr+"/healthyroute", "healthy"); err != nil {
		t.Fatalf("proxy did not start: %v", err)
	}
	if err := waitFor(f.client, "http://"+f.healthAddr+"/health/check", ""); err != nil {
		t.Fatalf("health check did not start: %v", err)
	}
	return f
}

func waitFor(client *http.Client, url, body string) error {
	deadline := time.Now().Add(3 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err != nil {
			last = err
			time.Sleep(20 * time.Millisecond)
			continue
		}
		got, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			last = readErr
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if resp.StatusCode != http.StatusOK || string(got) != body {
			last = fmt.Errorf("status %d body %q", resp.StatusCode, got)
			time.Sleep(20 * time.Millisecond)
			continue
		}
		return nil
	}
	return last
}

// serverHoldsClient reports whether this process has an accepted socket on
// serverPort whose peer is clientPort. The listening socket is excluded.
func serverHoldsClient(serverPort, clientPort int) bool {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		local, err := syscall.Getsockname(fd)
		if err != nil || sockaddrPort(local) != serverPort {
			continue
		}
		acc, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
		if err == nil && acc == 1 {
			continue
		}
		peer, err := syscall.Getpeername(fd)
		if err != nil {
			continue
		}
		if sockaddrPort(peer) == clientPort {
			return true
		}
	}
	return false
}

func acceptedOnPort(port int) int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	n := 0
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		local, err := syscall.Getsockname(fd)
		if err != nil || sockaddrPort(local) != port {
			continue
		}
		acc, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
		if err == nil && acc == 1 {
			continue
		}
		n++
	}
	return n
}

func sockaddrPort(sa syscall.Sockaddr) int {
	switch a := sa.(type) {
	case *syscall.SockaddrInet4:
		return a.Port
	case *syscall.SockaddrInet6:
		return a.Port
	default:
		return -1
	}
}

func clientPort(conn net.Conn) int {
	return conn.LocalAddr().(*net.TCPAddr).Port
}

// holdUntilDeadline dribbles drip (when non-empty) and reports whether
// serverPort still has the client socket accepted when maxConnectionHold
// elapses. drip must not contain CR or LF, so a partial header never
// completes and a short body never fills Content-Length.
//
// A read error is not enough on its own. net/http can half-close and then
// sleep before the accepted socket disappears, so the socket is polled
// until the deadline.
func holdUntilDeadline(conn net.Conn, serverPort int, drip []byte) (bool, error) {
	deadline := time.Now().Add(maxConnectionHold)
	buf := make([]byte, 64)
	seenHold := false
	peerClosed := false
	for time.Now().Before(deadline) {
		held := serverHoldsClient(serverPort, clientPort(conn))
		if held {
			seenHold = true
		} else if seenHold || peerClosed {
			return false, nil
		}
		remaining := time.Until(deadline)
		slice := 200 * time.Millisecond
		if remaining < slice {
			slice = remaining
		}
		if slice <= 0 {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(slice))
		_, err := conn.Read(buf)
		if err == nil {
			continue
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			if len(drip) > 0 {
				_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				_, _ = conn.Write(drip)
			}
			continue
		}
		peerClosed = true
	}
	if !seenHold && !peerClosed {
		return false, fmt.Errorf("listener on port %d never accepted the stalled connection", serverPort)
	}
	return serverHoldsClient(serverPort, clientPort(conn)), nil
}

func dial(addr string) (net.Conn, error) {
	return net.DialTimeout("tcp", addr, time.Second)
}

func TestStalledHeadersReleased(t *testing.T) {
	f := startSphinx(t)
	before := atomic.LoadInt32(f.hits)

	check := func(name, addr string, port int) error {
		conn, err := dial(addr)
		if err != nil {
			return fmt.Errorf("%s dial: %v", name, err)
		}
		defer conn.Close()
		// A request line and the start of a header, with no blank line.
		// Further writes are single letters, so the header never finishes.
		if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost:")); err != nil {
			return fmt.Errorf("%s write: %v", name, err)
		}
		held, err := holdUntilDeadline(conn, port, []byte("a"))
		if err != nil {
			return err
		}
		if held {
			return fmt.Errorf("%s kept a connection that dribbled an unfinished request header for %s", name, maxConnectionHold)
		}
		return nil
	}

	if err := runBoth(check, f); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(f.hits); got != before {
		t.Fatalf("stalled header reads reached the upstream %d times", got-before)
	}
	if err := waitFor(f.client, "http://"+f.proxyAddr+"/healthyroute", "healthy"); err != nil {
		t.Fatalf("proxy stopped accepting complete requests: %v", err)
	}
	if err := waitFor(f.client, "http://"+f.healthAddr+"/health/check", ""); err != nil {
		t.Fatalf("health check stopped accepting complete requests: %v", err)
	}
}

func TestStalledBodiesReleased(t *testing.T) {
	f := startSphinx(t)
	// Headers are complete. The body is declared large and then dribbled
	// one byte at a time so it never finishes.
	// 100000 is below net/http's maxPostHandlerReadBytes (256 KiB). A larger
	// declared body is discarded without reading, which closes the health
	// handler's connection even when no read deadline is set. This size is
	// one the server actually tries to read.
	req := "POST /healthyroute HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100000\r\n\r\n"
	healthReq := "POST /health/check HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100000\r\n\r\n"

	check := func(name, addr, payload string, port int) error {
		conn, err := dial(addr)
		if err != nil {
			return fmt.Errorf("%s dial: %v", name, err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte(payload)); err != nil {
			return fmt.Errorf("%s write: %v", name, err)
		}
		held, err := holdUntilDeadline(conn, port, []byte("b"))
		if err != nil {
			return err
		}
		if held {
			return fmt.Errorf("%s kept a connection that dribbled an unfinished request body for %s", name, maxConnectionHold)
		}
		return nil
	}

	errc := make(chan error, 2)
	go func() {
		errc <- check("proxy", f.proxyAddr, req, f.proxyPort)
	}()
	go func() {
		errc <- check("health-check", f.healthAddr, healthReq, f.healthPort)
	}()
	for i := 0; i < 2; i++ {
		if err := <-errc; err != nil {
			t.Error(err)
		}
	}
}

func TestIdleKeepAlivesReleased(t *testing.T) {
	f := startSphinx(t)
	check := func(name, addr, payload string, port int) error {
		conn, err := dial(addr)
		if err != nil {
			return fmt.Errorf("%s dial: %v", name, err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte(payload)); err != nil {
			return fmt.Errorf("%s write: %v", name, err)
		}
		if err := readOneResponse(conn); err != nil {
			return fmt.Errorf("%s read response: %v", name, err)
		}
		// No further bytes. An idle keep-alive must be dropped.
		held, err := holdUntilDeadline(conn, port, nil)
		if err != nil {
			return err
		}
		if held {
			return fmt.Errorf("%s kept an idle keep-alive connection for %s", name, maxConnectionHold)
		}
		return nil
	}

	proxyReq := "GET /healthyroute HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n"
	healthReq := "GET /health/check HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n"
	errc := make(chan error, 2)
	go func() {
		errc <- check("proxy", f.proxyAddr, proxyReq, f.proxyPort)
	}()
	go func() {
		errc <- check("health-check", f.healthAddr, healthReq, f.healthPort)
	}()
	for i := 0; i < 2; i++ {
		if err := <-errc; err != nil {
			t.Error(err)
		}
	}
}

func TestSlowResponseReaderReleased(t *testing.T) {
	f := startSphinx(t)
	conn, err := dial(f.proxyAddr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	// Complete request. The client never reads the streamed body, so the
	// proxy blocks writing the upstream response.
	payload := "GET /stream HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	held, err := holdUntilDeadline(conn, f.proxyPort, nil)
	if err != nil {
		t.Fatal(err)
	}
	if held {
		t.Fatalf("proxy kept a connection whose response was not read for %s", maxConnectionHold)
	}
}

func TestIncompleteConnectionCap(t *testing.T) {
	f := startSphinx(t)
	check := func(name, addr string, port int) error {
		conns := make([]net.Conn, 0, burstIncomplete)
		defer func() {
			for _, c := range conns {
				c.Close()
			}
		}()
		peak := 0
		for i := 0; i < burstIncomplete; i++ {
			conn, err := dial(addr)
			if err != nil {
				// A cap may refuse the TCP handshake once the limit is hit.
				break
			}
			conns = append(conns, conn)
			_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost:"))
			if n := acceptedOnPort(port); n > peak {
				peak = n
			}
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if n := acceptedOnPort(port); n > peak {
				peak = n
			}
			time.Sleep(20 * time.Millisecond)
		}
		if peak > maxHeldIncomplete {
			return fmt.Errorf("%s accepted %d connections for one burst of unfinished headers; limit is %d", name, peak, maxHeldIncomplete)
		}
		return nil
	}
	if err := runBoth(func(name, addr string, port int) error {
		return check(name, addr, port)
	}, f); err != nil {
		t.Fatal(err)
	}
}

func runBoth(check func(name, addr string, port int) error, f *sphinxFixture) error {
	errc := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		errc <- check("proxy", f.proxyAddr, f.proxyPort)
	}()
	go func() {
		defer wg.Done()
		errc <- check("health-check", f.healthAddr, f.healthPort)
	}()
	wg.Wait()
	close(errc)
	var msgs []string
	for err := range errc {
		if err != nil {
			msgs = append(msgs, err.Error())
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(msgs, "; "))
}

func readOneResponse(conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	defer conn.SetDeadline(time.Time{})
	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(status, " 200 ") {
		return fmt.Errorf("status %q", strings.TrimSpace(status))
	}
	contentLength := -1
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" {
			break
		}
		if len(line) >= 15 && strings.EqualFold(line[:15], "content-length:") {
			contentLength, err = strconv.Atoi(strings.TrimSpace(line[15:]))
			if err != nil {
				return err
			}
		}
	}
	if contentLength > 0 {
		if _, err := io.CopyN(io.Discard, reader, int64(contentLength)); err != nil {
			return err
		}
	}
	return nil
}
