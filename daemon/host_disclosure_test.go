package daemon

import (
	"io/ioutil"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Clever/sphinx/config"
)

// These tests are the spec for the proxy host leak. They fail while the
// director in LoadConfig replaces the caller's Host with the configured
// upstream and returns that upstream's response unchanged.
//
// A client that can open a connection to the listen port is not trusted to
// skip the rate limit. The tests therefore require:
//   - the upstream TCP connection still receives the request
//   - the upstream sees the caller's host in Host and in X-Forwarded-Host
//   - Location, Content-Location, and Link that name the upstream are
//     rewritten to the caller's host before the client sees them
//   - a body that repeats the Host the upstream was given does not contain
//     the upstream host
//   - once Sphinx starts refusing the caller, requests to an upstream host
//     learned from the proxy response are still served, because they never
//     pass through the limiter
//
// The local upstream stands in for whatever host proxy.host names. It builds
// absolute redirects from the Host header with net/http.Redirect, and it also
// emits its own base URL in Location, Content-Location, and Link. Both
// handlers that share this director (http and httplogger) are covered. The
// health-check listener does not proxy and is not part of this leak.

const callerHost = "public.example"

type capturedRequest struct {
	host          string
	forwardedHost string
	path          string
}

func startReflectingUpstream(t *testing.T) (base string, hostport string, seen func() capturedRequest) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %s", err)
	}
	hostport = ln.Addr().String()
	base = "http://" + hostport

	var mu sync.Mutex
	var last capturedRequest
	record := func(r *http.Request) {
		mu.Lock()
		last = capturedRequest{
			host:          r.Host,
			forwardedHost: r.Header.Get("X-Forwarded-Host"),
			path:          r.URL.Path,
		}
		mu.Unlock()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(r.Host))
	})
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		// Absolute URL from the Host header the proxy supplied, plus the
		// other response headers the proxy is expected to rewrite.
		w.Header().Set("Content-Location", "http://"+r.Host+"/self")
		w.Header().Set("Link", "<http://"+r.Host+"/next>; rel=\"next\"")
		http.Redirect(w, r, "http://"+r.Host+"/next", http.StatusFound)
	})
	mux.HandleFunc("/canonical", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		// This URL is the upstream's own base, not a copy of r.Host.
		canonical := base + "/elsewhere"
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Location", canonical)
		w.Header().Set("Content-Location", canonical)
		w.Header().Set("Link", "<"+canonical+">; rel=\"next\"")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("host=" + r.Host))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("direct"))
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return base, hostport, func() capturedRequest {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
}

func startProxy(t *testing.T, handlerName, upstreamBase string, max uint) string {
	t.Helper()
	conf := config.Config{
		Proxy: config.Proxy{
			Handler: handlerName,
			Host:    upstreamBase,
			Listen:  "127.0.0.1:0",
		},
		Storage: map[string]string{"type": "memory"},
		Limits: map[string]config.Limit{
			"clients": {
				Interval: 60,
				Max:      max,
				Keys: map[string]interface{}{
					"headers": map[string]interface{}{
						"names": []string{"X-Client-Id"},
					},
				},
				Matches: map[string]interface{}{
					"paths": map[string]interface{}{
						"match_any": []string{".*"},
					},
				},
			},
		},
	}
	d, err := New(conf)
	if err != nil {
		t.Fatalf("New daemon: %s", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %s", err)
	}
	srv := &http.Server{Handler: d.(*daemon)}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + ln.Addr().String()
}

func noFollowClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func proxyRequest(t *testing.T, client *http.Client, rawURL, hostHeader string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("new request: %s", err)
	}
	if hostHeader != "" {
		req.Host = hostHeader
	}
	req.Header.Set("X-Client-Id", "same-client")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request %s: %s", rawURL, err)
	}
	defer resp.Body.Close()
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %s", err)
	}
	return resp, string(body)
}

func headerURL(t *testing.T, name, value string) *url.URL {
	t.Helper()
	if value == "" {
		t.Fatalf("%s header is empty", name)
	}
	parsed := value
	if name == "Link" {
		start := strings.Index(value, "<")
		end := strings.Index(value, ">")
		if start < 0 || end < start {
			t.Fatalf("Link %q has no <url>", value)
		}
		parsed = value[start+1 : end]
	}
	u, err := url.Parse(parsed)
	if err != nil {
		t.Fatalf("parse %s %q: %s", name, value, err)
	}
	return u
}

func assertRewrittenToCaller(t *testing.T, h http.Header, upstreamHost, wantHost string, wantPath map[string]string) {
	t.Helper()
	for name, path := range wantPath {
		u := headerURL(t, name, h.Get(name))
		if u.Host == upstreamHost || strings.Contains(h.Get(name), upstreamHost) {
			t.Errorf("%s %q still names upstream %s", name, h.Get(name), upstreamHost)
		}
		if u.Host != wantHost {
			t.Errorf("%s host = %q, want caller host %q (full value %q)", name, u.Host, wantHost, h.Get(name))
		}
		if u.Path != path {
			t.Errorf("%s path = %q, want %q", name, u.Path, path)
		}
	}
}

func TestReflectedHostIsNotReturnedToClient(t *testing.T) {
	for _, handlerName := range []string{"http", "httplogger"} {
		t.Run(handlerName, func(t *testing.T) {
			upstreamBase, upstreamHost, seen := startReflectingUpstream(t)
			proxyBase := startProxy(t, handlerName, upstreamBase, 10)
			client := noFollowClient()

			t.Run("echo", func(t *testing.T) {
				resp, body := proxyRequest(t, client, proxyBase+"/echo", callerHost)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status %d, body %q", resp.StatusCode, body)
				}
				got := seen()
				if got.path != "/echo" {
					t.Fatalf("upstream path %q, request was not forwarded", got.path)
				}
				if got.host != callerHost {
					t.Errorf("upstream Host = %q, want caller host %q", got.host, callerHost)
				}
				if got.forwardedHost != callerHost {
					t.Errorf("upstream X-Forwarded-Host = %q, want %q", got.forwardedHost, callerHost)
				}
				if body != callerHost {
					t.Errorf("client body = %q, want caller host %q", body, callerHost)
				}
				if strings.Contains(body, upstreamHost) {
					t.Errorf("echoed body contains upstream host %s", upstreamHost)
				}
			})

			t.Run("redirect", func(t *testing.T) {
				resp, body := proxyRequest(t, client, proxyBase+"/reflect", callerHost)
				if resp.StatusCode != http.StatusFound {
					t.Fatalf("status %d, body %q", resp.StatusCode, body)
				}
				got := seen()
				if got.host != callerHost {
					t.Errorf("upstream Host = %q, want caller host %q", got.host, callerHost)
				}
				if got.forwardedHost != callerHost {
					t.Errorf("upstream X-Forwarded-Host = %q, want %q", got.forwardedHost, callerHost)
				}
				assertRewrittenToCaller(t, resp.Header, upstreamHost, callerHost, map[string]string{
					"Location":         "/next",
					"Link":             "/next",
					"Content-Location": "/self",
				})
				if strings.Contains(body, upstreamHost) {
					t.Errorf("redirect body contains upstream host %s: %s", upstreamHost, body)
				}
				if !strings.Contains(body, callerHost) {
					t.Errorf("redirect body %q does not contain caller host %s", body, callerHost)
				}
			})
		})
	}
}

func TestCanonicalUpstreamURLsAreRewrittenToClientHost(t *testing.T) {
	for _, handlerName := range []string{"http", "httplogger"} {
		t.Run(handlerName, func(t *testing.T) {
			upstreamBase, upstreamHost, seen := startReflectingUpstream(t)
			proxyBase := startProxy(t, handlerName, upstreamBase, 10)
			resp, body := proxyRequest(t, noFollowClient(), proxyBase+"/canonical", callerHost)
			if resp.StatusCode != http.StatusFound {
				t.Fatalf("status %d, body %q", resp.StatusCode, body)
			}
			got := seen()
			if got.path != "/canonical" {
				t.Fatalf("upstream path %q, request was not forwarded", got.path)
			}
			if got.host != callerHost {
				t.Errorf("upstream Host = %q, want caller host %q", got.host, callerHost)
			}
			if got.forwardedHost != callerHost {
				t.Errorf("upstream X-Forwarded-Host = %q, want %q", got.forwardedHost, callerHost)
			}
			assertRewrittenToCaller(t, resp.Header, upstreamHost, callerHost, map[string]string{
				"Location":         "/elsewhere",
				"Content-Location": "/elsewhere",
				"Link":             "/elsewhere",
			})
			if strings.Contains(body, upstreamHost) {
				t.Errorf("body contains upstream host %s: %s", upstreamHost, body)
			}
			if body != "host="+callerHost {
				t.Errorf("body = %q, want host=%s", body, callerHost)
			}
		})
	}
}

// TestDisclosedUpstreamHostBypassesRateLimit follows the client-visible
// redirect. The caller does not set a Host header of its own; it requests
// the proxy address. While the upstream host is in that response, calls to
// the URL the response names are not counted, including after Sphinx has
// started returning 429 for the same client.
func TestDisclosedUpstreamHostBypassesRateLimit(t *testing.T) {
	upstreamBase, upstreamHost, seen := startReflectingUpstream(t)
	proxyBase := startProxy(t, "http", upstreamBase, 1)
	proxyHost := strings.TrimPrefix(proxyBase, "http://")
	client := noFollowClient()

	resp, body := proxyRequest(t, client, proxyBase+"/reflect", "")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("first proxied status %d, body %q", resp.StatusCode, body)
	}
	if seen().path != "/reflect" {
		t.Fatalf("upstream was not contacted, path %q", seen().path)
	}

	limited, _ := proxyRequest(t, client, proxyBase+"/reflect", "")
	location := headerURL(t, "Location", resp.Header.Get("Location"))
	disclosed := location.Host == upstreamHost || strings.Contains(body, upstreamHost) ||
		strings.Contains(resp.Header.Get("Content-Location"), upstreamHost) ||
		strings.Contains(resp.Header.Get("Link"), upstreamHost)

	if disclosed {
		if location.Host != upstreamHost {
			t.Fatalf("response discloses upstream %s (Location %q body %q) but Location is not that host",
				upstreamHost, resp.Header.Get("Location"), body)
		}
		for i := 0; i < 3; i++ {
			directResp, directBody := proxyRequest(t, client, location.String(), "")
			if directResp.StatusCode == http.StatusTooManyRequests {
				t.Fatalf("direct call %d to disclosed host was rate limited: %s", i, directBody)
			}
			if directResp.StatusCode != http.StatusOK || directBody != "direct" {
				t.Fatalf("direct call %d to %s: status %d body %q", i, location.String(), directResp.StatusCode, directBody)
			}
		}
		if limited.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("proxied call after the limit was not refused: %d", limited.StatusCode)
		}
		t.Fatalf("proxy disclosed upstream %s via Location %q; 3 direct calls returned 200 after Sphinx returned %d",
			upstreamHost, resp.Header.Get("Location"), limited.StatusCode)
	}

	if location.Host != proxyHost || location.Path != "/next" {
		t.Errorf("Location = %q, want http://%s/next", resp.Header.Get("Location"), proxyHost)
	}
	if strings.Contains(body, upstreamHost) ||
		strings.Contains(resp.Header.Get("Content-Location"), upstreamHost) ||
		strings.Contains(resp.Header.Get("Link"), upstreamHost) {
		t.Errorf("response still contains upstream %s", upstreamHost)
	}
	got := seen()
	// The second proxied call is refused before it is forwarded, so the
	// captured request is still the first one.
	if got.host != proxyHost {
		t.Errorf("upstream Host = %q, want caller host %q", got.host, proxyHost)
	}
	if got.forwardedHost != proxyHost {
		t.Errorf("upstream X-Forwarded-Host = %q, want %q", got.forwardedHost, proxyHost)
	}
	if limited.StatusCode != http.StatusTooManyRequests {
		t.Errorf("second proxied request status = %d, want 429", limited.StatusCode)
	}
}
