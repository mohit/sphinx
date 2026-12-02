package daemon

import (
	"bufio"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Clever/sphinx/config"
)

// Client-supplied forwarding headers must not be forwarded upstream.
// Sphinx is the trust boundary for the peer it accepted, so the only
// address an upstream may see in X-Forwarded-For, X-Real-IP, or
// Forwarded is that immediate peer. These tests fail while the
// director preserves the client values and the standard reverse proxy
// appends the peer to the existing X-Forwarded-For list.

const proxyPeerIP = "127.0.0.1"

func TestProxyStripsClientForwardingHeaders(t *testing.T) {
	cases := []struct {
		name      string
		headers   [][2]string
		forbidden []string
		raw       bool
	}{
		{
			name:      "x-forwarded-for",
			headers:   [][2]string{{"X-Forwarded-For", "203.0.113.50"}},
			forbidden: []string{"203.0.113.50"},
		},
		{
			name: "x-forwarded-for-list",
			headers: [][2]string{
				{"X-Forwarded-For", "203.0.113.50, 198.51.100.20"},
				{"X-Forwarded-For", "2001:db8::50"},
			},
			forbidden: []string{"203.0.113.50", "198.51.100.20", "2001:db8::50"},
		},
		{
			name:      "x-real-ip",
			headers:   [][2]string{{"X-Real-IP", "203.0.113.51"}},
			forbidden: []string{"203.0.113.51"},
		},
		{
			name:      "forwarded",
			headers:   [][2]string{{"Forwarded", `for=203.0.113.52, for="[2001:db8::51]"`}},
			forbidden: []string{"203.0.113.52", "2001:db8::51"},
		},
		{
			name: "all-mixed-case",
			raw:  true,
			headers: [][2]string{
				{"x-forwarded-for", "203.0.113.50"},
				{"X-Real-Ip", "203.0.113.51"},
				{"Forwarded", "for=203.0.113.52"},
			},
			forbidden: []string{"203.0.113.50", "203.0.113.51", "203.0.113.52"},
		},
	}

	for _, handler := range []string{"http", "httplogger"} {
		handler := handler
		for _, tc := range cases {
			tc := tc
			t.Run(handler+"/"+tc.name, func(t *testing.T) {
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// Values canonicalizes names. "X-Real-IP" is stored as "X-Real-Ip".
					w.Header().Set("X-Test-Xff", strings.Join(r.Header.Values("X-Forwarded-For"), " | "))
					w.Header().Set("X-Test-Real-Ip", strings.Join(r.Header.Values("X-Real-IP"), " | "))
					w.Header().Set("X-Test-Forwarded", strings.Join(r.Header.Values("Forwarded"), " | "))
					w.Header().Set("X-Test-Host", r.Host)
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("proxied"))
				}))
				defer upstream.Close()

				listen := freeListenAddr(t)
				conf := forwardingProxyConfig(t, handler, upstream.URL, listen)
				d, err := New(conf)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				go d.Start()
				waitForListen(t, listen)

				upstreamHost := upstream.Listener.Addr().String()
				var resp *http.Response
				if tc.raw {
					resp = rawProxyRequest(t, listen, "/resources/item", tc.headers)
				} else {
					resp = clientProxyRequest(t, listen, "/resources/item", tc.headers)
				}
				defer resp.Body.Close()
				body, err := ioutil.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("read body: %v", err)
				}
				if resp.StatusCode != http.StatusOK || string(body) != "proxied" {
					t.Fatalf("request was not proxied: status %d body %q", resp.StatusCode, body)
				}
				if got := resp.Header.Get("X-Test-Host"); got != upstreamHost {
					t.Fatalf("upstream host %q, want %q (director did not handle this request)", got, upstreamHost)
				}

				got := http.Header{}
				if v := resp.Header.Get("X-Test-Xff"); v != "" {
					got["X-Forwarded-For"] = strings.Split(v, " | ")
				}
				if v := resp.Header.Get("X-Test-Real-Ip"); v != "" {
					got["X-Real-Ip"] = strings.Split(v, " | ")
				}
				if v := resp.Header.Get("X-Test-Forwarded"); v != "" {
					got["Forwarded"] = strings.Split(v, " | ")
				}
				assertForwardingHeaders(t, got, tc.forbidden)
			})
		}
	}
}

func forwardingProxyConfig(t *testing.T, handler, host, listen string) config.Config {
	t.Helper()
	raw := fmt.Sprintf(`
proxy:
  handler: %s
  host: %s
  listen: %s
  allow-on-error: true
storage:
  type: memory
health-check:
  enabled: false
limits:
  not-this-path:
    interval: 60
    max: 1000
    keys:
      ip: ""
    matches:
      paths:
        match_any:
          - "^/never$"
`, handler, host, listen)
	conf, err := config.LoadAndValidateYaml([]byte(raw))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	return conf
}

func freeListenAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", proxyPeerIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func waitForListen(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		last = err
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("proxy did not listen on %s: %v", addr, last)
}

func clientProxyRequest(t *testing.T, listen, path string, headers [][2]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+listen+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, hv := range headers {
		req.Header.Add(hv[0], hv[1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func rawProxyRequest(t *testing.T, listen, path string, headers [][2]string) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: %s\r\n", path, listen)
	for _, hv := range headers {
		fmt.Fprintf(&b, "%s: %s\r\n", hv[0], hv[1])
	}
	b.WriteString("Connection: close\r\n\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func assertForwardingHeaders(t *testing.T, got http.Header, forbidden []string) {
	t.Helper()
	for _, name := range []string{"X-Forwarded-For", "X-Real-Ip", "Forwarded"} {
		for _, v := range got[name] {
			lower := strings.ToLower(v)
			for _, bad := range forbidden {
				if strings.Contains(lower, strings.ToLower(bad)) {
					t.Errorf("%s contains client-supplied address %q in %q; only the immediate peer %s is allowed", name, bad, v, proxyPeerIP)
				}
			}
		}
	}
	for _, addr := range splitComma(got["X-Forwarded-For"]) {
		if addr != proxyPeerIP {
			t.Errorf("X-Forwarded-For address %q is not the immediate peer %s (values %q)", addr, proxyPeerIP, got["X-Forwarded-For"])
		}
	}
	for _, v := range got["X-Real-Ip"] {
		if strings.TrimSpace(v) != proxyPeerIP {
			t.Errorf("X-Real-IP %q is not the immediate peer %s", v, proxyPeerIP)
		}
	}
	for _, v := range got["Forwarded"] {
		for _, addr := range forwardedForParams(v) {
			bare := strings.Trim(addr, "[]")
			if bare != proxyPeerIP {
				t.Errorf("Forwarded for=%s is not the immediate peer %s (value %q)", addr, proxyPeerIP, v)
			}
		}
	}
}

func splitComma(values []string) []string {
	var out []string
	for _, v := range values {
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func forwardedForParams(v string) []string {
	var out []string
	for _, elem := range strings.Split(v, ",") {
		for _, param := range strings.Split(elem, ";") {
			param = strings.TrimSpace(param)
			if len(param) >= 4 && strings.EqualFold(param[:4], "for=") {
				out = append(out, strings.Trim(param[4:], `"`))
			}
		}
	}
	return out
}
