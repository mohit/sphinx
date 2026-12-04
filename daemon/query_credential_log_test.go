package daemon

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Clever/sphinx/config"
)

// queryCredentialParam is the query parameter that carries a client credential.
// queryCredentialValue is an obvious placeholder, not a real secret.
const (
	queryCredentialParam = "access_token"
	queryCredentialValue = "placeholder-query-secret"
)

// slowResponseDelay is longer than the kayvee rollup cutoff (500ms). Responses
// at least that slow are written as individual access-log lines.
const slowResponseDelay = 800 * time.Millisecond

// TestQueryCredentialOmittedFromAccessLog drives the daemon handler that Sphinx
// installs for every proxied request. A query credential must not be written to
// the process log for any response the access-log middleware records in full:
// rate-limit responses, upstream statuses other than a fast 200, and slow 200s.
func TestQueryCredentialOmittedFromAccessLog(t *testing.T) {
	t.Setenv("KAYVEE_LOG_LEVEL", "")

	cases := []struct {
		name         string
		handler      string
		method       string
		upstreamCode int
		delay        time.Duration
		unreachable  bool
		rateLimit    bool
		wantStatus   int
	}{
		{name: "rate_limited", handler: "http", method: http.MethodGet, upstreamCode: http.StatusOK, rateLimit: true, wantStatus: http.StatusTooManyRequests},
		{name: "upstream_not_found", handler: "http", method: http.MethodGet, upstreamCode: http.StatusNotFound, wantStatus: http.StatusNotFound},
		{name: "upstream_error", handler: "http", method: http.MethodGet, upstreamCode: http.StatusInternalServerError, wantStatus: http.StatusInternalServerError},
		{name: "upstream_unreachable", handler: "http", method: http.MethodGet, unreachable: true, wantStatus: http.StatusBadGateway},
		{name: "slow_success", handler: "http", method: http.MethodGet, upstreamCode: http.StatusOK, delay: slowResponseDelay, wantStatus: http.StatusOK},
		{name: "post_upstream_error", handler: "http", method: http.MethodPost, upstreamCode: http.StatusInternalServerError, wantStatus: http.StatusInternalServerError},
		{name: "upstream_not_found", handler: "httplogger", method: http.MethodGet, upstreamCode: http.StatusNotFound, wantStatus: http.StatusNotFound},
		{name: "upstream_error", handler: "httplogger", method: http.MethodGet, upstreamCode: http.StatusInternalServerError, wantStatus: http.StatusInternalServerError},
		{name: "upstream_unreachable", handler: "httplogger", method: http.MethodGet, unreachable: true, wantStatus: http.StatusBadGateway},
		{name: "slow_success", handler: "httplogger", method: http.MethodGet, upstreamCode: http.StatusOK, delay: slowResponseDelay, wantStatus: http.StatusOK},
		{name: "post_upstream_error", handler: "httplogger", method: http.MethodPost, upstreamCode: http.StatusInternalServerError, wantStatus: http.StatusInternalServerError},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.handler+"/"+tc.name, func(t *testing.T) {
			host := closedUpstreamURL(t)
			if !tc.unreachable {
				upstream := newUpstream(t, tc.upstreamCode, tc.delay)
				host = upstream.URL
			}
			max := 100
			if tc.rateLimit {
				max = 1
			}
			d := loadProxy(t, tc.handler, host, max)
			query := credentialQuery()

			logs := captureProcessLogs(t, func() {
				if tc.rateLimit {
					// Fill the one-request bucket. A fast 200 is rolled up and is not the line under test.
					first := proxyRequest(d, tc.method, query)
					if first.Code != http.StatusOK {
						t.Fatalf("priming request status = %d, want 200", first.Code)
					}
				}
				got := proxyRequest(d, tc.method, query)
				if got.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d", got.Code, tc.wantStatus)
				}
			})
			assertQueryCredentialNotLogged(t, logs)
		})
	}
}

// TestFastSuccessRollupOmitsQueryCredential checks the path that is aggregated
// instead of written as its own line. The credential still must not appear.
func TestFastSuccessRollupOmitsQueryCredential(t *testing.T) {
	t.Setenv("KAYVEE_LOG_LEVEL", "")
	for _, handler := range []string{"http", "httplogger"} {
		handler := handler
		t.Run(handler, func(t *testing.T) {
			upstream := newUpstream(t, http.StatusOK, 0)
			d := loadProxy(t, handler, upstream.URL, 100)
			logs := captureProcessLogs(t, func() {
				got := proxyRequest(d, http.MethodGet, credentialQuery())
				if got.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200", got.Code)
				}
			})
			if strings.Contains(logs, queryCredentialValue) {
				t.Errorf("rolled-up request log contains the query credential %s", queryCredentialParam)
			}
		})
	}
}

func assertQueryCredentialNotLogged(t *testing.T, logs string) {
	t.Helper()
	if !strings.Contains(logs, "request-finished") {
		t.Fatal("access log was not captured; expected a request-finished line")
	}
	if strings.Contains(logs, queryCredentialValue) {
		t.Errorf("access log contains the query credential %s", queryCredentialParam)
	}
	raw := queryCredentialParam + "=" + queryCredentialValue
	if strings.Contains(logs, raw) {
		t.Errorf("access log contains the raw query string for %s", queryCredentialParam)
	}
}

func credentialQuery() string {
	v := url.Values{}
	v.Set("q", "customer-record")
	v.Set(queryCredentialParam, queryCredentialValue)
	return v.Encode()
}

func loadProxy(t *testing.T, handler, host string, max int) *daemon {
	t.Helper()
	yaml := fmt.Sprintf(`
proxy:
  handler: %s
  host: %s
  listen: :6634
storage:
  type: memory
limits:
  all:
    interval: 60
    max: %d
    keys:
      ip: ""
`, handler, host, max)
	conf, err := config.LoadAndValidateYaml([]byte(yaml))
	if err != nil {
		t.Fatalf("config: %s", err)
	}
	d := &daemon{}
	if err := d.LoadConfig(conf); err != nil {
		t.Fatalf("LoadConfig: %s", err)
	}
	return d
}

func proxyRequest(d *daemon, method, rawQuery string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/resource?"+rawQuery, nil)
	rec := httptest.NewRecorder()
	d.ServeHTTP(rec, req)
	return rec
}

func newUpstream(t *testing.T, status int, delay time.Duration) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if delay > 0 {
			time.Sleep(delay)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "upstream")
	}))
	t.Cleanup(srv.Close)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	return srv
}

func closedUpstreamURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return "http://" + addr
}

// captureProcessLogs collects stderr and the standard logger while fn runs.
// The access-log middleware creates its logger from os.Stderr on each request,
// and the reverse proxy reports dial failures through the standard logger.
func captureProcessLogs(t *testing.T, fn func()) (logs string) {
	t.Helper()
	origStderr := os.Stderr
	origLogOut := log.Writer()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	log.SetOutput(w)

	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()

	defer func() {
		_ = w.Close()
		os.Stderr = origStderr
		log.SetOutput(origLogOut)
		<-done
		logs = buf.String()
	}()

	fn()
	return ""
}
