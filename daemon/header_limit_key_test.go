package daemon

import (
	"fmt"
	"io"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Clever/sphinx/config"
)

// Header limit keys must identify a caller by one canonical field value.
// Repeating the header used as a key is a bad request and must not be
// proxied. A single Authorization field that differs only by scheme case,
// or by extra spaces between the scheme and the token, is the same bucket
// and consumes that bucket's quota. The salt on the key does not change
// either rule: the hash is of the canonical value.

const (
	placeholderCredential = "Bearer placeholder-credential"
	placeholderToken      = "placeholder-token"
	upstreamBody          = "upstream-ok"
)

type headerRecorder struct {
	mu     sync.Mutex
	header string
	hits   [][]string
}

func (r *headerRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.hits = append(r.hits, append([]string(nil), req.Header[http.CanonicalHeaderKey(r.header)]...))
	r.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, upstreamBody)
}

func (r *headerRecorder) snapshot() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]string, len(r.hits))
	for i, hit := range r.hits {
		out[i] = append([]string(nil), hit...)
	}
	return out
}

func startHeaderLimiter(t *testing.T, rec *headerRecorder, max int, headerName, match string) *httptest.Server {
	t.Helper()
	upstream := httptest.NewServer(rec)
	t.Cleanup(upstream.Close)

	raw := fmt.Sprintf(`
proxy:
  handler: http
  host: http://placeholder.example
  listen: :0
storage:
  type: memory
limits:
  header-limit:
    interval: 60
    max: %d
    keys:
      headers:
        encrypt: "placeholder-salt"
        names:
          - %q
    matches:
      headers:
        match_any:
          - name: %q
            match: %q
      paths:
        match_any:
          - "/resources/.*"
`, max, headerName, headerName, match)

	conf, err := config.LoadAndValidateYaml([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	conf.Proxy.Host = upstream.URL

	sphinx, err := New(conf)
	if err != nil {
		t.Fatal(err)
	}
	handler, ok := sphinx.(http.Handler)
	if !ok {
		t.Fatal("daemon is not an HTTP handler")
	}
	proxy := httptest.NewServer(handler)
	t.Cleanup(proxy.Close)
	return proxy
}

func sendHeader(t *testing.T, client *http.Client, rawURL, name string, values ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL+"/resources/item", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range values {
		req.Header.Add(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func testClient(t *testing.T) *http.Client {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

// TestStableAuthorizationHeaderIsRateLimited is the control: one unchanged
// Authorization value fills a single bucket.
func TestStableAuthorizationHeaderIsRateLimited(t *testing.T) {
	rec := &headerRecorder{header: "Authorization"}
	proxy := startHeaderLimiter(t, rec, 1, "Authorization", "Bearer.*")
	client := testClient(t)

	code, body := sendHeader(t, client, proxy.URL, "Authorization", placeholderCredential)
	if code != http.StatusOK || body != upstreamBody {
		t.Fatalf("first request status=%d body=%q", code, body)
	}
	code, body = sendHeader(t, client, proxy.URL, "Authorization", placeholderCredential)
	if code != http.StatusTooManyRequests {
		t.Fatalf("second request status=%d body=%q, want 429", code, body)
	}
	if body == upstreamBody {
		t.Fatal("request over the limit was proxied")
	}
	hits := rec.snapshot()
	if len(hits) != 1 || len(hits[0]) != 1 || hits[0][0] != placeholderCredential {
		t.Fatalf("upstream Authorization values %#v", hits)
	}
}

// TestRepeatedAuthorizationHeaderIsNotProxied sends the same credential as
// the first Authorization value and a different second value on every
// request. Each repeat has to be rejected before the proxy runs, including
// while the quota is still unused. A later single-value request still uses
// that credential's own bucket.
func TestRepeatedAuthorizationHeaderIsNotProxied(t *testing.T) {
	rec := &headerRecorder{header: "Authorization"}
	proxy := startHeaderLimiter(t, rec, 100, "Authorization", "Bearer.*")
	client := testClient(t)

	for i := 0; i < 5; i++ {
		code, body := sendHeader(t, client, proxy.URL, "Authorization", placeholderCredential, fmt.Sprintf("variant-%d", i))
		if code != http.StatusBadRequest {
			t.Errorf("repeat %d status=%d body=%q, want 400", i, code, body)
		}
		if body == upstreamBody {
			t.Errorf("repeat %d was proxied", i)
		}
	}
	if hits := rec.snapshot(); len(hits) != 0 {
		t.Fatalf("upstream saw repeated Authorization requests: %#v", hits)
	}

	code, body := sendHeader(t, client, proxy.URL, "Authorization", placeholderCredential)
	if code != http.StatusOK || body != upstreamBody {
		t.Fatalf("single-value request status=%d body=%q", code, body)
	}
	hits := rec.snapshot()
	if len(hits) != 1 || len(hits[0]) != 1 || hits[0][0] != placeholderCredential {
		t.Fatalf("upstream Authorization values %#v", hits)
	}
}

// TestRepeatedGenericHeaderLimitKeyIsNotProxied covers the same join of
// every field value for a limit key other than Authorization.
func TestRepeatedGenericHeaderLimitKeyIsNotProxied(t *testing.T) {
	const headerName = "X-Client-Token"
	rec := &headerRecorder{header: headerName}
	proxy := startHeaderLimiter(t, rec, 100, headerName, ".*")
	client := testClient(t)

	for i := 0; i < 5; i++ {
		code, body := sendHeader(t, client, proxy.URL, headerName, placeholderToken, fmt.Sprintf("variant-%d", i))
		if code != http.StatusBadRequest {
			t.Errorf("repeat %d status=%d body=%q, want 400", i, code, body)
		}
		if body == upstreamBody {
			t.Errorf("repeat %d was proxied", i)
		}
	}
	if hits := rec.snapshot(); len(hits) != 0 {
		t.Fatalf("upstream saw repeated %s requests: %#v", headerName, hits)
	}

	code, body := sendHeader(t, client, proxy.URL, headerName, placeholderToken)
	if code != http.StatusOK || body != upstreamBody {
		t.Fatalf("single-value request status=%d body=%q", code, body)
	}
	hits := rec.snapshot()
	if len(hits) != 1 || len(hits[0]) != 1 || hits[0][0] != placeholderToken {
		t.Fatalf("upstream %s values %#v", headerName, hits)
	}
}

// TestAuthorizationCaseAndSpacingShareBucket checks that scheme case and
// extra spaces between the scheme and the token do not mint a new bucket.
// The matcher is case-insensitive so each of these requests is in scope
// for the limit; the bucket id is what has to fold them together.
func TestAuthorizationCaseAndSpacingShareBucket(t *testing.T) {
	rec := &headerRecorder{header: "Authorization"}
	proxy := startHeaderLimiter(t, rec, 1, "Authorization", "(?i)bearer +[^ ]+")
	client := testClient(t)

	code, body := sendHeader(t, client, proxy.URL, "Authorization", placeholderCredential)
	if code != http.StatusOK || body != upstreamBody {
		t.Fatalf("canonical request status=%d body=%q", code, body)
	}

	variants := []string{
		"bearer placeholder-credential",
		"BEARER placeholder-credential",
		"Bearer  placeholder-credential",
	}
	for _, variant := range variants {
		code, body = sendHeader(t, client, proxy.URL, "Authorization", variant)
		if code != http.StatusTooManyRequests {
			t.Errorf("variant %q status=%d body=%q, want 429", variant, code, body)
		}
		if body == upstreamBody {
			t.Errorf("variant %q was proxied", variant)
		}
	}
	hits := rec.snapshot()
	if len(hits) != 1 || len(hits[0]) != 1 || hits[0][0] != placeholderCredential {
		t.Fatalf("upstream Authorization values %#v", hits)
	}
}
