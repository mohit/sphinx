package handlers

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Clever/sphinx/config"
	"github.com/Clever/sphinx/ratelimiter"
)

// Compound bucket names join header components with a hyphen and skip a
// configured header that is absent. With no encrypt salt, the header value is
// stored raw, so a client who can set an earlier header can embed the
// separator and a later header name and land in another client's bucket.
//
// These tests assert the quota outcome a fix must preserve: an injected
// request must not consume the victim's remaining requests, the victim's own
// distinct requests must still share one bucket, and a third client must keep
// a separate bucket. They fail while the collision is present.

const injectionLimitMax = 3

func injectionConfig(limitBody string) string {
	return fmt.Sprintf(`
proxy:
  handler: http
  host: http://example.com
  listen: :8080
storage:
  type: memory
limits:
  tenant:
    interval: 120
    max: %d
%s
`, injectionLimitMax, limitBody)
}

func newInjectionLimiter(t *testing.T, yaml string) (http.Handler, http.Handler) {
	t.Helper()
	cfg, err := config.LoadAndValidateYaml([]byte(yaml))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	limiter, err := ratelimiter.New(cfg)
	if err != nil {
		t.Fatalf("ratelimiter: %v", err)
	}
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return NewHTTPLimiter(limiter, proxy, false), NewHTTPLogger(limiter, proxy)
}

// parsedRequest builds a request the same way net/http parses an inbound
// HTTP/1.1 message, so header names and values go through the server parser.
func parsedRequest(t *testing.T, path string, headers map[string]string) *http.Request {
	t.Helper()
	var raw strings.Builder
	fmt.Fprintf(&raw, "GET %s HTTP/1.1\r\nHost: example.com\r\n", path)
	for name, value := range headers {
		fmt.Fprintf(&raw, "%s: %s\r\n", name, value)
	}
	raw.WriteString("\r\n")
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw.String())))
	if err != nil {
		t.Fatalf("parsing request with headers %v: %v", headers, err)
	}
	return req
}

func statusOf(handler http.Handler, req *http.Request) int {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code
}

func requireStatus(t *testing.T, handler http.Handler, path string, headers map[string]string, want int) {
	t.Helper()
	got := statusOf(handler, parsedRequest(t, path, headers))
	if got != want {
		t.Fatalf("path %s headers %v: status %d, want %d", path, headers, got, want)
	}
}

type injectionCase struct {
	name      string
	limitBody string
	victim    map[string]string
	attacker  map[string]string
	other     map[string]string
	viaLogger bool
}

func TestDelimiterInjectionDoesNotExhaustAnotherClient(t *testing.T) {
	pathMatch := `
    keys:
      headers:
        names:
          - "Second"
          - "First"
    matches:
      paths:
        match_any:
          - "/resources/.*"
`
	threeHeaders := `
    keys:
      headers:
        names:
          - "Third"
          - "First"
          - "Second"
    matches:
      paths:
        match_any:
          - "/resources/.*"
`
	bearerMatch := `
    keys:
      headers:
        names:
          - "X-Device-Id"
          - "Authorization"
    matches:
      headers:
        match_any:
          - name: "Authorization"
            match: "Bearer.*"
      paths:
        match_any:
          - "/resources/.*"
`

	cases := []injectionCase{
		{
			name:      "two unsalted headers, omitted later header",
			limitBody: pathMatch,
			victim:    map[string]string{"First": "alice", "Second": "device"},
			attacker:  map[string]string{"First": "alice-Second:device"},
			other:     map[string]string{"First": "bob", "Second": "phone"},
		},
		{
			name:      "three unsalted headers, omitted later headers",
			limitBody: threeHeaders,
			victim:    map[string]string{"First": "alice", "Second": "device", "Third": "lab"},
			attacker:  map[string]string{"First": "alice-Second:device-Third:lab"},
			other:     map[string]string{"First": "bob", "Second": "phone", "Third": "home"},
		},
		{
			name:      "header matcher still matches the injected value",
			limitBody: bearerMatch,
			victim:    map[string]string{"Authorization": "Bearer alice", "X-Device-Id": "device"},
			attacker:  map[string]string{"Authorization": "Bearer alice-X-Device-Id:device"},
			other:     map[string]string{"Authorization": "Bearer bob", "X-Device-Id": "phone"},
		},
		{
			name:      "logger handler shares the same bucket store",
			limitBody: pathMatch,
			victim:    map[string]string{"First": "alice", "Second": "device"},
			attacker:  map[string]string{"First": "alice-Second:device"},
			other:     map[string]string{"First": "bob", "Second": "phone"},
			viaLogger: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			limiter, logger := newInjectionLimiter(t, injectionConfig(tc.limitBody))
			attackerHandler := limiter
			if tc.viaLogger {
				attackerHandler = logger
			}
			const path = "/resources/123"

			requireStatus(t, limiter, path, tc.victim, http.StatusOK)

			for i := 0; i < injectionLimitMax+2; i++ {
				statusOf(attackerHandler, parsedRequest(t, path, tc.attacker))
			}

			// Victim used one request. The injected requests must leave the
			// other two, and the next one must still be limited.
			requireStatus(t, limiter, path, tc.victim, http.StatusOK)
			requireStatus(t, limiter, path, tc.victim, http.StatusOK)
			requireStatus(t, limiter, path, tc.victim, StatusTooManyRequests)

			for i := 0; i < injectionLimitMax; i++ {
				requireStatus(t, limiter, path, tc.other, http.StatusOK)
			}
			requireStatus(t, limiter, path, tc.other, StatusTooManyRequests)
		})
	}
}
