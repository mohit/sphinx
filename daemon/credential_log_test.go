package daemon

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Clever/sphinx/common"
	"github.com/Clever/sphinx/config"
)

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

func newDaemonServer(t *testing.T, handler string) *httptest.Server {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)

	conf, err := config.LoadAndValidateYaml([]byte(fmt.Sprintf(`
proxy:
  handler: %s
  host: %s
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
`, handler, backend.URL)))
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(conf)
	if err != nil {
		t.Fatal(err)
	}
	h, ok := d.(http.Handler)
	if !ok {
		t.Fatal("daemon does not serve HTTP")
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func TestDaemonRateLimitedRequestDoesNotLogSecretHeaders(t *testing.T) {
	buf := captureLog(t)
	srv := newDaemonServer(t, "http")
	client := &http.Client{Timeout: 5 * time.Second}

	first := sendSecretRequest(t, client, srv.URL)
	if first.StatusCode != http.StatusNoContent {
		t.Fatalf("first status = %d, want %d", first.StatusCode, http.StatusNoContent)
	}
	assertLogOmitsSecretHeaderValues(t, buf.String())

	buf.Reset()
	second := sendSecretRequest(t, client, srv.URL)
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want %d", second.StatusCode, http.StatusTooManyRequests)
	}
	assertEventLoggedWithoutSecrets(t, buf.String(), "ratelimited", "/resources/special")
}

func TestDaemonHTTPLoggerDoesNotLogSecretHeaders(t *testing.T) {
	buf := captureLog(t)
	srv := newDaemonServer(t, "httplogger")
	client := &http.Client{Timeout: 5 * time.Second}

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
		t.Fatalf("second status = %d, want %d", second.StatusCode, http.StatusNoContent)
	}
	secondLog := buf.String()
	assertEventLoggedWithoutSecrets(t, secondLog, "http-logger", "/resources/special")
	if !strings.Contains(secondLog, `"limit":true`) {
		t.Fatalf("expected logger event for a full bucket, got %s", secondLog)
	}
}
