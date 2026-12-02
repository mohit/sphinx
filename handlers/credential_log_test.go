package handlers

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Clever/sphinx/common"
	"github.com/Clever/sphinx/config"
	"github.com/Clever/sphinx/ratelimiter"
)

// Same placeholders as common/logger_credential_test.go. They are not credentials.
const (
	placeholderCookieOne           = "placeholder-cookie-one"
	placeholderCookieTwo           = "placeholder-cookie-two"
	placeholderAuthorization       = "placeholder-authorization"
	placeholderProxyAuthorization  = "placeholder-proxy-authorization"
	placeholderAPIKey              = "placeholder-api-key"
	placeholderAPIToken            = "placeholder-api-token"
	placeholderUnlistedHeaderValue = "placeholder-unlisted"
)

func secretHeaderValues() []string {
	return []string{
		placeholderCookieOne,
		placeholderCookieTwo,
		placeholderAuthorization,
		placeholderProxyAuthorization,
		placeholderAPIKey,
		placeholderAPIToken,
		placeholderUnlistedHeaderValue,
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	common.Log.SetOutput(buf)
	t.Cleanup(func() {
		common.Log.SetOutput(os.Stderr)
	})
	return buf
}

func assertLogOmitsSecretHeaderValues(t *testing.T, logText string) {
	t.Helper()
	for _, value := range secretHeaderValues() {
		if strings.Contains(logText, value) {
			t.Fatalf("log contains request header value %q; credential headers must be redacted\nlog: %s", value, logText)
		}
	}
}

func assertEventLoggedWithoutSecrets(t *testing.T, logText, title, path string) {
	t.Helper()
	if !strings.Contains(logText, title) {
		t.Fatalf("expected log event %q, got %s", title, logText)
	}
	if !strings.Contains(logText, path) {
		t.Fatalf("expected path %q in log, got %s", path, logText)
	}
	assertLogOmitsSecretHeaderValues(t, logText)
}

func secretRequest(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL+"/resources/special", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Add("Cookie", placeholderCookieOne)
	req.Header.Add("Cookie", placeholderCookieTwo)
	req.Header.Set("Authorization", placeholderAuthorization)
	req.Header.Set("Proxy-Authorization", placeholderProxyAuthorization)
	req.Header.Set("X-Api-Key", placeholderAPIKey)
	req.Header.Set("X-Api-Token", placeholderAPIToken)
	req.Header.Set("X-Unlisted-Secret", placeholderUnlistedHeaderValue)
	req.Header.Set("X-Bucket", "shared-bucket")
	req.Header.Set("Accept", "text/plain")
	return req
}

func sendSecretRequest(t *testing.T, client *http.Client, rawURL string) *http.Response {
	t.Helper()
	resp, err := client.Do(secretRequest(t, rawURL))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func memoryLimiterConfig(t *testing.T) config.Config {
	t.Helper()
	conf, err := config.LoadAndValidateYaml([]byte(`
proxy:
  handler: http
  host: http://127.0.0.1:9
  listen: :6634
storage:
  type: memory
limits:
  all-traffic:
    interval: 60
    max: 1
    keys:
      headers:
        names:
          - "X-Bucket"
    matches:
      paths:
        match_any:
          - ".*"
`))
	if err != nil {
		t.Fatal(err)
	}
	return conf
}

func newClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second}
}

type statusProxy struct {
	called bool
}

func (p *statusProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.called = true
	w.WriteHeader(http.StatusNoContent)
}

func newRealLimiter(t *testing.T) ratelimiter.RateLimiter {
	t.Helper()
	limiter, err := ratelimiter.New(memoryLimiterConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	return limiter
}

// errorRateLimiter selects the handler branch that runs when storage fails.
// Header values are not taken from its result; ServeHTTP logs the request it parsed.
type errorRateLimiter struct{}

func (errorRateLimiter) Add(common.Request) ([]ratelimiter.Status, error) {
	return nil, errors.New("storage-unavailable")
}

func TestRateLimitedRequestDoesNotLogSecretHeaders(t *testing.T) {
	buf := captureLog(t)
	proxy := &statusProxy{}
	srv := httptest.NewServer(NewHTTPLimiter(newRealLimiter(t), proxy, false))
	t.Cleanup(srv.Close)
	client := newClient()

	first := sendSecretRequest(t, client, srv.URL)
	if first.StatusCode != http.StatusNoContent {
		t.Fatalf("first status = %d, want %d", first.StatusCode, http.StatusNoContent)
	}
	if !proxy.called {
		t.Fatal("expected the first request to be proxied")
	}
	assertLogOmitsSecretHeaderValues(t, buf.String())

	buf.Reset()
	proxy.called = false
	second := sendSecretRequest(t, client, srv.URL)
	if second.StatusCode != StatusTooManyRequests {
		t.Fatalf("second status = %d, want %d", second.StatusCode, StatusTooManyRequests)
	}
	if proxy.called {
		t.Fatal("rate-limited request must not be proxied")
	}
	assertEventLoggedWithoutSecrets(t, buf.String(), "ratelimited", "/resources/special")
}

func TestStorageErrorDoesNotLogSecretHeaders(t *testing.T) {
	cases := []struct {
		name         string
		allowOnError bool
		wantStatus   int
		wantProxied  bool
	}{
		{name: "block", allowOnError: false, wantStatus: http.StatusInternalServerError, wantProxied: false},
		{name: "allow", allowOnError: true, wantStatus: http.StatusNoContent, wantProxied: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := captureLog(t)
			proxy := &statusProxy{}
			handler := httpRateLimiter{
				rateLimiter:  errorRateLimiter{},
				proxy:        proxy,
				allowOnError: tc.allowOnError,
			}
			srv := httptest.NewServer(handler)
			t.Cleanup(srv.Close)

			resp := sendSecretRequest(t, newClient(), srv.URL)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			if proxy.called != tc.wantProxied {
				t.Fatalf("proxied = %v, want %v", proxy.called, tc.wantProxied)
			}
			text := buf.String()
			assertEventLoggedWithoutSecrets(t, text, "error", "/resources/special")
			if !strings.Contains(text, "storage-unavailable") {
				t.Fatalf("expected storage error in log, got %s", text)
			}
		})
	}
}

func TestHTTPLoggerDoesNotLogSecretHeaders(t *testing.T) {
	buf := captureLog(t)
	proxy := &statusProxy{}
	srv := httptest.NewServer(NewHTTPLogger(newRealLimiter(t), proxy))
	t.Cleanup(srv.Close)
	client := newClient()

	first := sendSecretRequest(t, client, srv.URL)
	if first.StatusCode != http.StatusNoContent {
		t.Fatalf("first status = %d, want %d", first.StatusCode, http.StatusNoContent)
	}
	firstLog := buf.String()
	assertEventLoggedWithoutSecrets(t, firstLog, "http-logger", "/resources/special")
	if !strings.Contains(firstLog, `"limit":false`) {
		t.Fatalf("expected logger event for an allowed request, got %s", firstLog)
	}

	buf.Reset()
	second := sendSecretRequest(t, client, srv.URL)
	if second.StatusCode != http.StatusNoContent {
		t.Fatalf("second status = %d, want %d; httplogger proxies even when the bucket is full", second.StatusCode, http.StatusNoContent)
	}
	if !proxy.called {
		t.Fatal("expected httplogger to proxy the request")
	}
	secondLog := buf.String()
	assertEventLoggedWithoutSecrets(t, secondLog, "http-logger", "/resources/special")
	if !strings.Contains(secondLog, `"limit":true`) {
		t.Fatalf("expected logger event for a full bucket, got %s", secondLog)
	}
}

// A storage error in httplogger mode returns before the request log. That line
// must stay free of header values as well.
func TestHTTPLoggerStorageErrorDoesNotLogSecretHeaders(t *testing.T) {
	buf := captureLog(t)
	proxy := &statusProxy{}
	handler := httpRateLogger{
		rateLimiter: errorRateLimiter{},
		proxy:       proxy,
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	resp := sendSecretRequest(t, newClient(), srv.URL)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
	if !proxy.called {
		t.Fatal("expected httplogger to proxy after a storage error")
	}
	assertLogOmitsSecretHeaderValues(t, buf.String())
}
