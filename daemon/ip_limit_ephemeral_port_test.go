package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/Clever/sphinx/common"
	"github.com/Clever/sphinx/config"
	"github.com/Clever/sphinx/handlers"
)

// IP limits identify a client by address. A new TCP connection gets a new
// source port, and that port must not create a new bucket or reset the count.
// The http handler stops proxying once the configured maximum is reached.
// The httplogger handler still proxies, and records the same shared bucket.

func TestIPLimitAppliesAcrossEphemeralPorts(t *testing.T) {
	const max = 2
	backend, hits := newCountingBackend(t)
	proxy := startConfiguredDaemon(t, ipLimitYAML("http", backend.URL, max, false), nil)

	client := &portRecordingClient{ip: net.ParseIP("127.0.0.1")}
	limited := proxy.URL + "/limited/resource"

	code, hdr, body := client.get(t, limited, "")
	if code != http.StatusOK || body != "proxied" {
		t.Fatalf("first request: status %d body %q headers %v", code, body, hdr)
	}
	expectLimitHeaders(t, hdr, "per-ip", max, max-1)

	// A path outside the limit must be proxied and must not spend the IP budget.
	code, _, body = client.get(t, proxy.URL+"/other", "")
	if code != http.StatusOK || body != "proxied" {
		t.Fatalf("unmatched path: status %d body %q", code, body)
	}

	code, hdr, body = client.get(t, limited, "")
	if code != http.StatusOK || body != "proxied" {
		t.Fatalf("second request: status %d body %q", code, body)
	}
	expectLimitHeaders(t, hdr, "per-ip", max, 0)

	upstreamBeforeRejects := atomic.LoadInt32(hits)
	for n := 0; n < 5; n++ {
		code, hdr, body = client.get(t, limited, "")
		if code != handlers.StatusTooManyRequests {
			t.Fatalf("request on a new source port past the per-IP maximum was proxied: status %d body %q remaining %q ports %v",
				code, body, hdr.Get("X-Ratelimit-Remaining"), client.addrs)
		}
		if body != "" {
			t.Fatalf("rejected request wrote a body %q", body)
		}
		expectLimitHeaders(t, hdr, "per-ip", max, 0)
	}
	if got := atomic.LoadInt32(hits); got != upstreamBeforeRejects {
		t.Fatalf("upstream handled %d extra request(s) after the per-IP maximum", got-upstreamBeforeRejects)
	}
	client.assertDistinctSourcePorts(t)

	other := &portRecordingClient{ip: net.ParseIP("127.0.0.2")}
	code, hdr, body = other.get(t, limited, "")
	if code != http.StatusOK || body != "proxied" {
		t.Fatalf("a second client IP should have its own bucket: status %d body %q", code, body)
	}
	expectLimitHeaders(t, hdr, "per-ip", max, max-1)
	other.assertDistinctSourcePorts(t)
}

func TestIPLimitAppliesAcrossEphemeralPortsIPv6(t *testing.T) {
	const max = 2
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatalf("listen on [::1]: %v", err)
	}
	backend, hits := newCountingBackend(t)
	proxy := startConfiguredDaemon(t, ipLimitYAML("http", backend.URL, max, false), ln)

	client := &portRecordingClient{ip: net.ParseIP("::1")}
	limited := proxy.URL + "/limited/resource"
	for i := 1; i <= max; i++ {
		code, hdr, body := client.get(t, limited, "")
		if code != http.StatusOK || body != "proxied" {
			t.Fatalf("ipv6 request %d: status %d body %q", i, code, body)
		}
		expectLimitHeaders(t, hdr, "per-ip", max, max-i)
	}
	before := atomic.LoadInt32(hits)
	code, hdr, body := client.get(t, limited, "")
	if code != handlers.StatusTooManyRequests {
		t.Fatalf("ipv6 request on a new source port past the per-IP maximum was proxied: status %d body %q remaining %q ports %v",
			code, body, hdr.Get("X-Ratelimit-Remaining"), client.addrs)
	}
	if atomic.LoadInt32(hits) != before {
		t.Fatal("upstream handled the rejected ipv6 request")
	}
	client.assertDistinctSourcePorts(t)
}

func TestIPAndHeaderLimitSharesIPAcrossEphemeralPorts(t *testing.T) {
	const max = 2
	backend, hits := newCountingBackend(t)
	proxy := startConfiguredDaemon(t, ipLimitYAML("http", backend.URL, max, true), nil)
	client := &portRecordingClient{ip: net.ParseIP("127.0.0.1")}
	limited := proxy.URL + "/limited/resource"

	for i := 1; i <= max; i++ {
		code, hdr, body := client.get(t, limited, "Bearer same-client")
		if code != http.StatusOK || body != "proxied" {
			t.Fatalf("compound request %d: status %d body %q", i, code, body)
		}
		expectLimitHeaders(t, hdr, "per-ip", max, max-i)
	}
	before := atomic.LoadInt32(hits)
	code, hdr, body := client.get(t, limited, "Bearer same-client")
	if code != handlers.StatusTooManyRequests {
		t.Fatalf("same header and IP on a new source port was proxied: status %d body %q remaining %q ports %v",
			code, body, hdr.Get("X-Ratelimit-Remaining"), client.addrs)
	}
	if atomic.LoadInt32(hits) != before {
		t.Fatal("upstream handled the rejected compound request")
	}
	client.assertDistinctSourcePorts(t)

	// A different header is a different bucket, including its own IP key.
	otherHeader := &portRecordingClient{ip: net.ParseIP("127.0.0.1")}
	code, hdr, body = otherHeader.get(t, limited, "Bearer other-client")
	if code != http.StatusOK || body != "proxied" {
		t.Fatalf("different header: status %d body %q", code, body)
	}
	expectLimitHeaders(t, hdr, "per-ip", max, max-1)

	otherIP := &portRecordingClient{ip: net.ParseIP("127.0.0.2")}
	code, hdr, body = otherIP.get(t, limited, "Bearer same-client")
	if code != http.StatusOK || body != "proxied" {
		t.Fatalf("different IP, same header: status %d body %q", code, body)
	}
	expectLimitHeaders(t, hdr, "per-ip", max, max-1)
}

func TestIPLimitLoggerSharesBucketAcrossEphemeralPorts(t *testing.T) {
	const max = 2
	var logs bytes.Buffer
	common.Log.SetOutput(&logs)
	t.Cleanup(func() { common.Log.SetOutput(os.Stderr) })

	backend, hits := newCountingBackend(t)
	proxy := startConfiguredDaemon(t, ipLimitYAML("httplogger", backend.URL, max, false), nil)
	client := &portRecordingClient{ip: net.ParseIP("127.0.0.1")}
	limited := proxy.URL + "/limited/resource"

	for n := 0; n < max+3; n++ {
		code, _, body := client.get(t, limited, "")
		if code != http.StatusOK || body != "proxied" {
			t.Fatalf("logger request %d: status %d body %q", n+1, code, body)
		}
	}
	if got := atomic.LoadInt32(hits); got != int32(max+3) {
		t.Fatalf("httplogger proxied %d requests, want %d", got, max+3)
	}
	client.assertDistinctSourcePorts(t)

	entries := httpLoggerEntries(t, logs.Bytes())
	if len(entries) < max+3 {
		t.Fatalf("got %d http-logger lines, want at least %d: %s", len(entries), max+3, logs.String())
	}
	entries = entries[len(entries)-(max+3):]
	for i, entry := range entries {
		remote, _ := entry["remoteaddr"].(string)
		if remote != client.addrs[i] {
			t.Fatalf("logger remoteaddr %q, client local addr %q", remote, client.addrs[i])
		}
		remaining, _ := entry["X-Ratelimit-Remaining"].(string)
		limitedFlag, _ := entry["limit"].(bool)
		var wantRemaining string
		var wantLimited bool
		if i < max {
			wantRemaining = strconv.Itoa(max - (i + 1))
			wantLimited = false
		} else {
			wantRemaining = "0"
			wantLimited = true
		}
		if remaining != wantRemaining || limitedFlag != wantLimited {
			t.Fatalf("logger request %d on port %s: remaining %q limit %v, want remaining %q limit %v",
				i+1, remote, remaining, limitedFlag, wantRemaining, wantLimited)
		}
	}

	other := &portRecordingClient{ip: net.ParseIP("127.0.0.2")}
	logs.Reset()
	code, _, body := other.get(t, limited, "")
	if code != http.StatusOK || body != "proxied" {
		t.Fatalf("logger other IP: status %d body %q", code, body)
	}
	otherEntries := httpLoggerEntries(t, logs.Bytes())
	if len(otherEntries) != 1 {
		t.Fatalf("logger other IP entries: %s", logs.String())
	}
	if otherEntries[0]["X-Ratelimit-Remaining"] != "1" || otherEntries[0]["limit"] != false {
		t.Fatalf("other IP should start its own bucket, log %#v", otherEntries[0])
	}
}

func ipLimitYAML(handler, backend string, max int, withHeader bool) string {
	keys := "      ip: \"\""
	if withHeader {
		keys = "      headers:\n        names:\n          - Authorization\n      ip: \"\""
	}
	return fmt.Sprintf(`
proxy:
  handler: %s
  host: %s
  listen: :6635
  allow-on-error: false
storage:
  type: memory
limits:
  per-ip:
    interval: 120
    max: %d
    keys:
%s
    matches:
      paths:
        match_any:
          - "^/limited"
`, handler, backend, max, keys)
}

func newCountingBackend(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxied"))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func startConfiguredDaemon(t *testing.T, yamlText string, ln net.Listener) *httptest.Server {
	t.Helper()
	conf, err := config.LoadAndValidateYaml([]byte(yamlText))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	d, err := New(conf)
	if err != nil {
		t.Fatalf("daemon: %v", err)
	}
	handler, ok := d.(http.Handler)
	if !ok {
		t.Fatal("daemon does not serve HTTP")
	}
	srv := httptest.NewUnstartedServer(handler)
	if ln != nil {
		srv.Listener.Close()
		srv.Listener = ln
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func expectLimitHeaders(t *testing.T, hdr http.Header, bucket string, limit, remaining int) {
	t.Helper()
	if hdr.Get("X-Ratelimit-Bucket") != bucket {
		t.Fatalf("X-Ratelimit-Bucket %q, want %q (headers %#v)", hdr.Get("X-Ratelimit-Bucket"), bucket, hdr)
	}
	if hdr.Get("X-Ratelimit-Limit") != strconv.Itoa(limit) {
		t.Fatalf("X-Ratelimit-Limit %q, want %d (headers %#v)", hdr.Get("X-Ratelimit-Limit"), limit, hdr)
	}
	if hdr.Get("X-Ratelimit-Remaining") != strconv.Itoa(remaining) {
		t.Fatalf("X-Ratelimit-Remaining %q, want %d (headers %#v)", hdr.Get("X-Ratelimit-Remaining"), remaining, hdr)
	}
}

type portRecordingClient struct {
	ip    net.IP
	addrs []string
}

func (c *portRecordingClient) get(t *testing.T, rawURL, authorization string) (int, http.Header, string) {
	t.Helper()
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: c.ip}}
	httpClient := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				c.addrs = append(c.addrs, conn.LocalAddr().String())
				return conn, nil
			},
		},
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header.Clone(), string(body)
}

func (c *portRecordingClient) assertDistinctSourcePorts(t *testing.T) {
	t.Helper()
	if len(c.addrs) < 2 {
		t.Fatalf("expected multiple connections, got %v", c.addrs)
	}
	seen := map[string]bool{}
	for _, addr := range c.addrs {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("local address %q: %v", addr, err)
		}
		if !net.ParseIP(host).Equal(c.ip) {
			t.Fatalf("local address %q is not %s", addr, c.ip)
		}
		if port == "" || seen[port] {
			t.Fatalf("source port was reused, addresses %v", c.addrs)
		}
		seen[port] = true
	}
}

func httpLoggerEntries(t *testing.T, raw []byte) []map[string]interface{} {
	t.Helper()
	var entries []map[string]interface{}
	for _, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var entry map[string]interface{}
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if entry["title"] == "http-logger" {
			entries = append(entries, entry)
		}
	}
	return entries
}
