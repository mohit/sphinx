package daemon

import (
	"io/ioutil"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Clever/sphinx/config"
	"github.com/Clever/sphinx/handlers"
)

// TestPackagedRateLimitCapsClientAcrossForwardedFor loads the Debian
// package policy (deb/sphinx/etc/sphinx/sphinx.yaml, started by
// deb/sphinx/etc/init/sphinx.conf) and requires that one client connection
// cannot obtain extra proxied requests by changing X-Forwarded-For.
//
// The packaged storage is redis. redis.Storage.Create/Add identify a bucket
// by that same name string (GET/INCRBY on the name). These tests switch only
// the storage type to memory, which identifies buckets by the same string, so
// the packaged limits, matchers, and http handler run without a redis server.
// The upstream host is a local counter; the limit decision does not use it.
//
// While the packaged key includes X-Forwarded-For, the request that changes
// the header is forwarded and this test fails. A fix must keep that request
// under the same cap and must not forward it.
func TestPackagedRateLimitCapsClientAcrossForwardedFor(t *testing.T) {
	packaged, err := config.New("../deb/sphinx/etc/sphinx/sphinx.yaml")
	if err != nil {
		t.Fatalf("load packaged config: %s", err)
	}
	if packaged.Proxy.Handler != "http" {
		t.Fatalf("packaged handler is %q; this test covers the enforcing http handler", packaged.Proxy.Handler)
	}
	max, interval := tightestPackagedLimit(t, packaged)

	cases := []struct {
		name string
		path string
		auth string
	}{
		{
			name: "special resources without authorization",
			path: "/special/resources/widget",
			auth: "",
		},
		{
			name: "resources special without authorization",
			path: "/resources/item/special",
			auth: "",
		},
		{
			name: "special resources with stable authorization placeholder",
			path: "/special/resources/widget",
			auth: "Bearer placeholder",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			upstreamHits := uint64(0)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddUint64(&upstreamHits, 1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("proxied"))
			}))
			defer upstream.Close()

			conf := packaged
			conf.Storage = map[string]string{"type": "memory"}
			conf.Proxy.Host = upstream.URL

			proxy, conns := newPackagedProxy(t, conf)
			defer proxy.Close()

			client := &http.Client{
				Transport: &http.Transport{
					DisableKeepAlives:   false,
					MaxIdleConns:        1,
					MaxIdleConnsPerHost: 1,
					MaxConnsPerHost:     1,
					ForceAttemptHTTP2:   false,
				},
			}
			defer client.CloseIdleConnections()

			target := proxy.URL + tc.path
			started := time.Now()
			const stableForwardedFor = "203.0.113.10"
			const otherForwardedFor = "203.0.113.11"

			for i := uint(0); i < max; i++ {
				status := sendPackagedRequest(t, client, target, stableForwardedFor, tc.auth)
				if status != http.StatusOK {
					t.Fatalf("request %d/%d with a stable X-Forwarded-For: status %d, want %d",
						i+1, max, status, http.StatusOK)
				}
			}
			if got := atomic.LoadUint64(&upstreamHits); got != uint64(max) {
				t.Fatalf("upstream received %d requests after %d allowed requests; want %d", got, max, max)
			}

			status := sendPackagedRequest(t, client, target, stableForwardedFor, tc.auth)
			if status != handlers.StatusTooManyRequests {
				t.Fatalf("request past max with the same X-Forwarded-For: status %d, want %d",
					status, handlers.StatusTooManyRequests)
			}
			if got := atomic.LoadUint64(&upstreamHits); got != uint64(max) {
				t.Fatalf("over-limit request was forwarded; upstream received %d, want %d", got, max)
			}

			// Same connection, same path, same authorization. Only the
			// client-supplied forwarding header changes. This must not open
			// a new quota, and it must not be forwarded.
			status = sendPackagedRequest(t, client, target, otherForwardedFor, tc.auth)
			forwarded := atomic.LoadUint64(&upstreamHits)
			dialed := atomic.LoadInt32(conns)
			if dialed != 1 {
				t.Fatalf("client dialed %d connections; want 1 reused connection", dialed)
			}
			if status != handlers.StatusTooManyRequests || forwarded != uint64(max) {
				t.Fatalf("request with a new X-Forwarded-For on the reused connection: status %d, want %d; upstream received %d, want the cap %d",
					status, handlers.StatusTooManyRequests, forwarded, max)
			}
			if elapsed := time.Since(started); elapsed >= interval {
				t.Fatalf("requests took %s, which is not inside the %s limit interval", elapsed, interval)
			}
		})
	}
}

func tightestPackagedLimit(t *testing.T, conf config.Config) (max uint, interval time.Duration) {
	t.Helper()
	if len(conf.Limits) == 0 {
		t.Fatal("packaged config has no limits")
	}
	first := true
	var seconds uint
	for name, lim := range conf.Limits {
		if lim.Max < 1 || lim.Interval < 1 {
			t.Fatalf("limit %s has max %d interval %d", name, lim.Max, lim.Interval)
		}
		if first || lim.Max < max {
			max = lim.Max
		}
		if first || lim.Interval < seconds {
			seconds = lim.Interval
		}
		first = false
	}
	return max, time.Duration(seconds) * time.Second
}

func newPackagedProxy(t *testing.T, conf config.Config) (*httptest.Server, *int32) {
	t.Helper()
	d, err := New(conf)
	if err != nil {
		t.Fatalf("daemon from packaged config: %s", err)
	}
	handler, ok := d.(http.Handler)
	if !ok {
		t.Fatal("daemon does not implement http.Handler")
	}
	var conns int32
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			atomic.AddInt32(&conns, 1)
		}
	}
	srv.Start()
	return srv, &conns
}

func sendPackagedRequest(t *testing.T, client *http.Client, rawURL, forwardedFor, authorization string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("build request: %s", err)
	}
	req.Header.Set("X-Forwarded-For", forwardedFor)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request %s: %s", rawURL, err)
	}
	defer resp.Body.Close()
	_, _ = ioutil.ReadAll(resp.Body)
	return resp.StatusCode
}
