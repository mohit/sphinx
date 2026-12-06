package handlers

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Clever/sphinx/config"
	"github.com/Clever/sphinx/ratelimiter"
)

// These tests are the spec for header rate-limit keys.
//
// HTTP stores header names in canonical form. A limit configured with any
// other spelling of the same header must still count each distinct value in
// its own bucket. Callers who send that header spend only their own
// allowance. A caller who omits the header spends the empty-key bucket, and
// does not spend a bucket belonging to a caller who sent the header.
//
// The tests talk to the HTTP handler over a real connection so the server
// parses and canonicalizes the header before the limiter sees it.

func headerQuotaYAML(names []string, encrypt string, max int, matchHeaders bool, withIP bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, `proxy:
  handler: http
  host: http://example.test
  listen: :8080
storage:
  type: memory
limits:
  tenant-quota:
    interval: 60
    max: %d
    keys:
      headers:
        names:
`, max)
	for _, name := range names {
		fmt.Fprintf(&b, "          - %q\n", name)
	}
	if encrypt != "" {
		fmt.Fprintf(&b, "        encrypt: %q\n", encrypt)
	}
	if withIP {
		b.WriteString("      ip: \"\"\n")
	}
	b.WriteString(`    matches:
      paths:
        match_any:
          - "/resources/.*"
`)
	if matchHeaders {
		b.WriteString("      headers:\n        match_any:\n")
		for _, name := range names {
			fmt.Fprintf(&b, "          - name: %q\n", name)
		}
	}
	return b.String()
}

func startQuotaProxy(t *testing.T, yaml string) *httptest.Server {
	t.Helper()
	cfg, err := config.LoadAndValidateYaml([]byte(yaml))
	if err != nil {
		t.Fatalf("config: %v\n%s", err, yaml)
	}
	limiter, err := ratelimiter.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return httptest.NewServer(NewHTTPLimiter(limiter, proxy, false))
}

// roundTrip writes one HTTP/1.1 request on a new connection. headerLines are
// raw "Name: value" lines, so the test chooses the on-the-wire spelling.
func roundTrip(t *testing.T, addr, path string, headerLines []string) (code int, remaining string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return exchange(t, conn, bufio.NewReader(conn), addr, path, headerLines, true)
}

// exchange writes one request and reads the response. reader must be the
// only buffered reader on conn so keep-alive responses are not split across
// buffers. closeConn sends Connection: close; otherwise the TCP connection,
// and therefore RemoteAddr, stays the same for the next call.
func exchange(t *testing.T, conn net.Conn, reader *bufio.Reader, addr, path string, headerLines []string, closeConn bool) (code int, remaining string) {
	t.Helper()
	connHeader := "keep-alive"
	if closeConn {
		connHeader = "close"
	}
	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: %s\r\n", path, addr, connHeader)
	for _, line := range headerLines {
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("header line must be a single line: %q", line)
		}
		req.WriteString(line)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		t.Fatal(err)
	}

	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header.Get("X-Ratelimit-Remaining")
}

func requireFreshBucket(t *testing.T, code int, remaining string) {
	t.Helper()
	if code != http.StatusOK {
		t.Fatalf("status = %d, want %d (a distinct header value must have its own allowance)", code, http.StatusOK)
	}
	if remaining == "" {
		t.Fatal("limit did not apply: response has no X-Ratelimit-Remaining")
	}
	if remaining != "0" {
		t.Fatalf("remaining = %q, want 0 for a fresh bucket of max 1", remaining)
	}
}

func requireExhausted(t *testing.T, code int) {
	t.Helper()
	if code != StatusTooManyRequests {
		t.Fatalf("status = %d, want %d (repeat of the same header value must spend the same bucket)", code, StatusTooManyRequests)
	}
}

// TestHeaderQuotaNonCanonicalNameIsolatesCallers checks that a header limit
// key configured with a non-canonical name still isolates callers by value.
func TestHeaderQuotaNonCanonicalNameIsolatesCallers(t *testing.T) {
	cases := []struct {
		configured string
		wireNames  []string
	}{
		{configured: "x-api-key", wireNames: []string{"X-Api-Key", "x-api-key", "X-API-KEY"}},
		{configured: "X-API-KEY", wireNames: []string{"X-Api-Key", "x-api-key", "X-API-KEY"}},
		{configured: "x-API-Key", wireNames: []string{"X-Api-Key", "x-api-key"}},
		{configured: "authorization", wireNames: []string{"Authorization", "authorization", "AUTHORIZATION"}},
		{configured: "AUTHORIZATION", wireNames: []string{"Authorization", "authorization"}},
	}
	for _, tc := range cases {
		t.Run(tc.configured, func(t *testing.T) {
			srv := startQuotaProxy(t, headerQuotaYAML([]string{tc.configured}, "", 1, true, false))
			defer srv.Close()
			addr := srv.Listener.Addr().String()

			code, remaining := roundTrip(t, addr, "/resources/1", []string{tc.wireNames[0] + ": tenant-a"})
			requireFreshBucket(t, code, remaining)

			for _, wire := range tc.wireNames {
				code, _ = roundTrip(t, addr, "/resources/1", []string{wire + ": tenant-a"})
				requireExhausted(t, code)
			}

			code, remaining = roundTrip(t, addr, "/resources/1", []string{tc.wireNames[0] + ": tenant-b"})
			requireFreshBucket(t, code, remaining)
		})
	}
}

// TestHeaderQuotaSaltedNonCanonicalNameIsolatesCallers covers the salted key
// branch. Different values must still land in different buckets.
func TestHeaderQuotaSaltedNonCanonicalNameIsolatesCallers(t *testing.T) {
	srv := startQuotaProxy(t, headerQuotaYAML([]string{"x-api-key"}, "test-salt", 1, true, false))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	code, remaining := roundTrip(t, addr, "/resources/1", []string{"X-Api-Key: tenant-a"})
	requireFreshBucket(t, code, remaining)

	code, _ = roundTrip(t, addr, "/resources/1", []string{"x-api-key: tenant-a"})
	requireExhausted(t, code)

	code, remaining = roundTrip(t, addr, "/resources/1", []string{"X-API-KEY: tenant-b"})
	requireFreshBucket(t, code, remaining)
}

// TestHeaderQuotaCompoundKeysKeepNonCanonicalHeader checks a limit whose
// bucket is the combination of a canonical header and a non-canonical one.
// Callers who share the canonical value and differ only in the other header
// must not share a bucket.
func TestHeaderQuotaCompoundKeysKeepNonCanonicalHeader(t *testing.T) {
	srv := startQuotaProxy(t, headerQuotaYAML([]string{"Authorization", "x-tenant"}, "", 1, true, false))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	first := []string{"Authorization: tenant-a", "X-Tenant: one"}
	code, remaining := roundTrip(t, addr, "/resources/1", first)
	requireFreshBucket(t, code, remaining)

	code, _ = roundTrip(t, addr, "/resources/1", []string{"authorization: tenant-a", "x-tenant: one"})
	requireExhausted(t, code)

	code, remaining = roundTrip(t, addr, "/resources/1", []string{"Authorization: tenant-a", "X-Tenant: two"})
	requireFreshBucket(t, code, remaining)

	code, remaining = roundTrip(t, addr, "/resources/1", []string{"Authorization: tenant-b", "X-TENANT: one"})
	requireFreshBucket(t, code, remaining)
}

// TestHeaderQuotaAllNonCanonicalCompoundKeys keeps every configured header
// in the bucket when none of the configured spellings are canonical.
func TestHeaderQuotaAllNonCanonicalCompoundKeys(t *testing.T) {
	srv := startQuotaProxy(t, headerQuotaYAML([]string{"x-api-key", "x-tenant"}, "", 1, true, false))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	code, remaining := roundTrip(t, addr, "/resources/1", []string{"X-Api-Key: tenant-a", "X-Tenant: one"})
	requireFreshBucket(t, code, remaining)

	code, remaining = roundTrip(t, addr, "/resources/1", []string{"X-Api-Key: tenant-a", "X-Tenant: two"})
	requireFreshBucket(t, code, remaining)

	code, _ = roundTrip(t, addr, "/resources/1", []string{"x-api-key: tenant-a", "x-tenant: two"})
	requireExhausted(t, code)
}

// TestHeaderQuotaMultiValueHeaderIsolates checks that the joined header
// values, not merely the fact that the header was present, choose the bucket.
func TestHeaderQuotaMultiValueHeaderIsolates(t *testing.T) {
	srv := startQuotaProxy(t, headerQuotaYAML([]string{"x-api-key"}, "", 1, true, false))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	code, remaining := roundTrip(t, addr, "/resources/1", []string{"X-Api-Key: one", "X-Api-Key: two"})
	requireFreshBucket(t, code, remaining)

	code, remaining = roundTrip(t, addr, "/resources/1", []string{"x-api-key: one"})
	requireFreshBucket(t, code, remaining)

	code, _ = roundTrip(t, addr, "/resources/1", []string{"X-API-KEY: one", "X-API-KEY: two"})
	requireExhausted(t, code)
}

// TestHeaderQuotaIPKeyDoesNotSeparateSameAddressCallers checks a limit that
// also keys on the TCP address. Both requests share one connection, so they
// share RemoteAddr. They differ only in the configured header and must still
// have separate allowances.
func TestHeaderQuotaIPKeyDoesNotSeparateSameAddressCallers(t *testing.T) {
	srv := startQuotaProxy(t, headerQuotaYAML([]string{"x-api-key"}, "", 1, true, true))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)

	code, remaining := exchange(t, conn, reader, addr, "/resources/1", []string{"X-Api-Key: tenant-a"}, false)
	requireFreshBucket(t, code, remaining)

	code, remaining = exchange(t, conn, reader, addr, "/resources/1", []string{"X-Api-Key: tenant-b"}, true)
	requireFreshBucket(t, code, remaining)
}

// TestHeaderQuotaOmittedHeaderDoesNotSpendKeyedQuota checks that a caller
// who leaves the header out, and a caller who sends an empty value, do not
// spend the bucket of a caller who sent a value.
func TestHeaderQuotaOmittedHeaderDoesNotSpendKeyedQuota(t *testing.T) {
	srv := startQuotaProxy(t, headerQuotaYAML([]string{"x-api-key"}, "", 1, false, false))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	code, remaining := roundTrip(t, addr, "/resources/1", []string{"X-Api-Key: tenant-a"})
	requireFreshBucket(t, code, remaining)

	code, remaining = roundTrip(t, addr, "/resources/1", nil)
	requireFreshBucket(t, code, remaining)

	code, remaining = roundTrip(t, addr, "/resources/1", []string{"X-Api-Key:"})
	requireFreshBucket(t, code, remaining)

	// The empty-key bucket was spent by the omitted request. Another
	// omission is limited. The caller who sent a value is not.
	code, _ = roundTrip(t, addr, "/resources/1", nil)
	requireExhausted(t, code)

	code, _ = roundTrip(t, addr, "/resources/1", []string{"x-api-key: tenant-a"})
	requireExhausted(t, code)

	code, remaining = roundTrip(t, addr, "/resources/1", []string{"X-Api-Key: tenant-b"})
	requireFreshBucket(t, code, remaining)
}

// TestHeaderQuotaRepeatedOmissionSharesEmptyBucket checks that two callers
// who both omit the configured header share one bucket.
func TestHeaderQuotaRepeatedOmissionSharesEmptyBucket(t *testing.T) {
	srv := startQuotaProxy(t, headerQuotaYAML([]string{"x-api-key"}, "", 1, false, false))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	code, remaining := roundTrip(t, addr, "/resources/1", nil)
	requireFreshBucket(t, code, remaining)

	code, _ = roundTrip(t, addr, "/resources/1", nil)
	requireExhausted(t, code)
}

// TestHeaderQuotaCanonicalNameIsolatesCallers is the same contract when the
// configured spelling is already canonical.
func TestHeaderQuotaCanonicalNameIsolatesCallers(t *testing.T) {
	srv := startQuotaProxy(t, headerQuotaYAML([]string{"X-Api-Key"}, "", 1, true, false))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	code, remaining := roundTrip(t, addr, "/resources/1", []string{"x-api-key: tenant-a"})
	requireFreshBucket(t, code, remaining)

	code, _ = roundTrip(t, addr, "/resources/1", []string{"X-API-KEY: tenant-a"})
	requireExhausted(t, code)

	code, remaining = roundTrip(t, addr, "/resources/1", []string{"X-Api-Key: tenant-b"})
	requireFreshBucket(t, code, remaining)
}

// TestHeaderQuotaUnmatchedPathIsNotLimited checks that a request outside the
// path matcher does not spend a header bucket.
func TestHeaderQuotaUnmatchedPathIsNotLimited(t *testing.T) {
	srv := startQuotaProxy(t, headerQuotaYAML([]string{"x-api-key"}, "", 1, true, false))
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	code, remaining := roundTrip(t, addr, "/other", []string{"X-Api-Key: tenant-a"})
	if code != http.StatusOK {
		t.Fatalf("status = %d, want %d", code, http.StatusOK)
	}
	if remaining != "" {
		t.Fatalf("unmatched path spent a bucket, remaining = %q", remaining)
	}

	code, remaining = roundTrip(t, addr, "/resources/1", []string{"X-Api-Key: tenant-a"})
	requireFreshBucket(t, code, remaining)
}
