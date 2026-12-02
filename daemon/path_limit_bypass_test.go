package daemon

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Clever/sphinx/config"
)

// These tests are the spec for the unnormalized-path rate-limit bypass.
// They fail while Sphinx matches and forwards the raw request path.
// A fix must keep an upstream that resolves dot segments (as nginx 1.24.0
// does before serving a file) from delivering a limited route more times
// than the configured max. Either normalizing before the limit is counted
// and before the proxy forwards, or rejecting a path whose cleaned form
// differs from the request, satisfies that.

const (
	protectedSpecial   = "/special/resources/secret"
	protectedResources = "/resources/x/special"
	protectedGeneric   = "/generic/resources/item"
	bodySpecial        = "special-secret"
	bodyResources      = "resources-special"
	bodyGeneric        = "generic-item"
)

// normalizeUpstreamURI applies nginx 1.24.0 ngx_http_parse_complex_uri with
// merge_slashes on (the default in ngx_http_core_merge_srv_conf). nginx runs
// that on any request-target containing "/." or "%" before location matching
// and before ngx_http_map_uri_to_path copies the normalized URI onto a root.
// Paths that escape above the root are rejected, matching nginx's 400.
func normalizeUpstreamURI(requestTarget string) (string, error) {
	path := requestTarget
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if path == "" || path[0] != '/' {
		return "", fmt.Errorf("invalid request target %q", requestTarget)
	}
	return nginxComplexURI(path)
}

func TestNormalizeUpstreamURI(t *testing.T) {
	// Vectors checked against nginx 1.24.0 serving files from root: each
	// input returned the file at the expected path, and "/../..." returned 400.
	ok := []struct{ in, want string }{
		{"/special/resources/secret", protectedSpecial},
		{"/special/./resources/secret", protectedSpecial},
		{"/special/foo/../resources/secret", protectedSpecial},
		{"/static/../special/resources/secret", protectedSpecial},
		{"/static/./../special/resources/secret", protectedSpecial},
		{"/generic/./resources/item", protectedGeneric},
		{"/special/%2e/resources/secret", protectedSpecial},
		{"/special/%2E/resources/secret", protectedSpecial},
		{"/static/%2e%2e/special/resources/secret", protectedSpecial},
		{"/resources/../special/resources/secret", protectedSpecial},
		{"/static/../resources/x/special", protectedResources},
	}
	for _, tc := range ok {
		got, err := normalizeUpstreamURI(tc.in)
		if err != nil {
			t.Errorf("%s: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.in, got, tc.want)
		}
	}
	if _, err := normalizeUpstreamURI("/../special/resources/secret"); err == nil {
		t.Error("path that escapes the root was accepted")
	}
}

// nginxComplexURI is ngx_http_parse_complex_uri from nginx 1.24.0
// src/http/ngx_http_parse.c, merge_slashes = 1. The usual[] bitmap is the
// non-Win32 table from that file. Percent-decoding is reprocessed in the
// state that preceded the escape, which is how "%2e" and "%2e%2e" become
// dot segments.
func nginxComplexURI(raw string) (string, error) {
	src := []byte(raw)
	out := make([]byte, len(src))
	u := 0
	state := ngxUsual
	quotedState := ngxUsual
	var decoded byte

	p := 0
	if len(src) == 0 {
		return "", fmt.Errorf("empty uri")
	}
	ch := src[p]
	p++

	next := func() {
		if p >= len(src) {
			p = len(src) + 1
			ch = 0
			return
		}
		ch = src[p]
		p++
	}

	for p <= len(src) {
		switch state {
		case ngxUsual:
			if nginxUsual(ch) {
				out[u] = ch
				u++
				next()
				continue
			}
			switch ch {
			case '/':
				state = ngxSlash
				out[u] = ch
				u++
			case '%':
				quotedState = state
				state = ngxQuoted
			case '?', '#':
				p = len(src) + 1
			case '.':
				out[u] = ch
				u++
			default:
				out[u] = ch
				u++
			}
			next()
		case ngxSlash:
			if nginxUsual(ch) {
				state = ngxUsual
				out[u] = ch
				u++
				next()
				continue
			}
			switch ch {
			case '/':
				// merge_slashes on: drop the extra slash
			case '.':
				state = ngxDot
				out[u] = ch
				u++
			case '%':
				quotedState = state
				state = ngxQuoted
			case '?', '#':
				p = len(src) + 1
			default:
				state = ngxUsual
				out[u] = ch
				u++
			}
			next()
		case ngxDot:
			if nginxUsual(ch) {
				state = ngxUsual
				out[u] = ch
				u++
				next()
				continue
			}
			switch ch {
			case '/':
				state = ngxSlash
				u--
			case '.':
				state = ngxDotDot
				out[u] = ch
				u++
			case '%':
				quotedState = state
				state = ngxQuoted
			case '?', '#':
				u--
				p = len(src) + 1
			default:
				state = ngxUsual
				out[u] = ch
				u++
			}
			next()
		case ngxDotDot:
			if nginxUsual(ch) {
				state = ngxUsual
				out[u] = ch
				u++
				next()
				continue
			}
			switch ch {
			case '/', '?', '#':
				u -= 4
				if u < 0 {
					return "", fmt.Errorf("invalid uri %q", raw)
				}
				for {
					if u < 0 {
						return "", fmt.Errorf("invalid uri %q", raw)
					}
					if out[u] == '/' {
						u++
						break
					}
					u--
				}
				if ch == '?' || ch == '#' {
					p = len(src) + 1
					break
				}
				state = ngxSlash
			case '%':
				quotedState = state
				state = ngxQuoted
			default:
				state = ngxUsual
				out[u] = ch
				u++
			}
			next()
		case ngxQuoted:
			var ok bool
			decoded, ok = unhex(ch)
			if !ok {
				return "", fmt.Errorf("invalid escape in %q", raw)
			}
			state = ngxQuotedSecond
			next()
		case ngxQuotedSecond:
			low, ok := unhex(ch)
			if !ok {
				return "", fmt.Errorf("invalid escape in %q", raw)
			}
			ch = (decoded << 4) + low
			if ch == 0 {
				return "", fmt.Errorf("invalid uri %q", raw)
			}
			if ch == '%' || ch == '#' || ch == '?' {
				state = ngxUsual
				out[u] = ch
				u++
				next()
				continue
			}
			state = quotedState
			// Decoded byte is processed again by the restored state.
		default:
			return "", fmt.Errorf("bad state")
		}
	}

	if state == ngxQuoted || state == ngxQuotedSecond {
		return "", fmt.Errorf("truncated escape in %q", raw)
	}
	if state == ngxDot {
		u--
	} else if state == ngxDotDot {
		u -= 4
		if u < 0 {
			return "", fmt.Errorf("invalid uri %q", raw)
		}
		for {
			if u < 0 {
				return "", fmt.Errorf("invalid uri %q", raw)
			}
			if out[u] == '/' {
				u++
				break
			}
			u--
		}
	}
	if u < 0 || u > len(out) {
		return "", fmt.Errorf("invalid uri %q", raw)
	}
	return string(out[:u]), nil
}

const (
	ngxUsual = iota
	ngxSlash
	ngxDot
	ngxDotDot
	ngxQuoted
	ngxQuotedSecond
)

// nginxUsual is the non-Win32 usual[] table in ngx_http_parse.c.
func nginxUsual(ch byte) bool {
	var usual = [8]uint32{
		0x00000000,
		0x7fff37d6,
		0xffffffff,
		0x7fffffff,
		0xffffffff,
		0xffffffff,
		0xffffffff,
		0xffffffff,
	}
	return usual[ch>>5]&(1<<(ch&0x1f)) != 0
}

func unhex(ch byte) (byte, bool) {
	switch {
	case ch >= '0' && ch <= '9':
		return ch - '0', true
	case ch >= 'a' && ch <= 'f':
		return ch - 'a' + 10, true
	case ch >= 'A' && ch <= 'F':
		return ch - 'A' + 10, true
	default:
		return 0, false
	}
}

// normalizingUpstream is an origin that resolves the request-target the way
// nginx 1.24.0 does, then serves the resource at the normalized path.
// It reads the bytes Sphinx's reverse proxy actually writes.
type normalizingUpstream struct {
	ln     net.Listener
	mu     sync.Mutex
	served map[string]int
	seen   []string
}

func startNormalizingUpstream(t *testing.T) *normalizingUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &normalizingUpstream{ln: ln, served: map[string]int{}}
	go u.serve()
	t.Cleanup(func() { ln.Close() })
	return u
}

func (u *normalizingUpstream) port() int {
	return u.ln.Addr().(*net.TCPAddr).Port
}

func (u *normalizingUpstream) serve() {
	for {
		conn, err := u.ln.Accept()
		if err != nil {
			return
		}
		go u.handle(conn)
	}
}

func (u *normalizingUpstream) handle(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" || h == "\n" {
			break
		}
	}
	fields := strings.Fields(strings.TrimRight(line, "\r\n"))
	if len(fields) < 2 {
		writeHTTP(conn, http.StatusBadRequest, "bad-request")
		return
	}
	target := fields[1]
	u.mu.Lock()
	u.seen = append(u.seen, target)
	u.mu.Unlock()

	normalized, err := normalizeUpstreamURI(target)
	if err != nil {
		writeHTTP(conn, http.StatusBadRequest, "bad-request")
		return
	}
	body, protected := map[string]string{
		protectedSpecial:   bodySpecial,
		protectedResources: bodyResources,
		protectedGeneric:   bodyGeneric,
	}[normalized]
	if !protected {
		writeHTTP(conn, http.StatusNotFound, "absent")
		return
	}
	u.mu.Lock()
	u.served[normalized]++
	u.mu.Unlock()
	writeHTTP(conn, http.StatusOK, body)
}

func (u *normalizingUpstream) servedCount(path string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.served[path]
}

func (u *normalizingUpstream) targets() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]string, len(u.seen))
	copy(out, u.seen)
	return out
}

func writeHTTP(w io.Writer, code int, body string) {
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}

func TestUnnormalizedPathBypassesRateLimit(t *testing.T) {
	upstream := startNormalizingUpstream(t)
	conf, err := config.LoadAndValidateYaml([]byte(fmt.Sprintf(`
proxy:
  handler: http
  host: http://127.0.0.1:%d
  listen: :6634
storage:
  type: memory
limits:
  sample-limit:
    interval: 60
    max: 1
    keys:
      headers:
        names:
          - Authorization
    excludes:
      paths:
        match_any:
          - "/static/.*"
    matches:
      headers:
        match_any:
          - name: "Authorization"
            match: "Bearer.*"
          - name: "X-Forwarded-For"
      paths:
        match_any:
          - "/special/resources/.*"
          - "/resources/.*/special$"
  global-limit:
    interval: 60
    max: 1
    keys:
      headers:
        names:
          - Authorization
    matches:
      paths:
        match_any:
          - "/generic/resources/.*"
`, upstream.port())))
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(conf)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(d.(http.Handler))
	t.Cleanup(proxy.Close)

	client := &http.Client{Timeout: 0}
	// Do not follow a redirect to the cleaned path. That second request is a
	// new request and is outside this assertion.
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	do := func(path string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, proxy.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer client")
		req.Header.Set("X-Forwarded-For", "203.0.113.10")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		buf, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(buf)
	}

	code, body := do(protectedSpecial)
	if code != http.StatusOK || body != bodySpecial {
		t.Fatalf("canonical special route: status %d body %q, upstream saw %v",
			code, body, upstream.targets())
	}
	code, body = do(protectedSpecial)
	if code != http.StatusTooManyRequests {
		t.Fatalf("canonical special route was not limited on the second request: status %d body %q, upstream saw %v",
			code, body, upstream.targets())
	}
	if got := upstream.servedCount(protectedSpecial); got != 1 {
		t.Fatalf("upstream served %s %d times after two canonical requests", protectedSpecial, got)
	}

	// Each of these normalizes to /special/resources/secret. The quota for
	// that route is already spent, so none of them may be served.
	bypasses := []string{
		"/special/./resources/secret",
		"/special/foo/../resources/secret",
		"/static/../special/resources/secret",
		"/static/./../special/resources/secret",
		"/special/%2e/resources/secret",
		"/special/%2E/resources/secret",
		"/static/%2e%2e/special/resources/secret",
		// The raw path still contains "/special/resources/", so the unanchored
		// pattern matches it today. It normalizes to the same limited route
		// and must stay unserved once that route's quota is spent.
		"/resources/../special/resources/secret",
	}
	for _, path := range bypasses {
		code, body := do(path)
		if body == bodySpecial || code == http.StatusOK {
			t.Errorf("%s bypassed the limit: status %d body %q", path, code, body)
		}
	}
	if got := upstream.servedCount(protectedSpecial); got != 1 {
		t.Errorf("upstream served %s %d times; limit is 1. request-targets: %v",
			protectedSpecial, got, upstream.targets())
	}

	// Same bucket as the special route (one header key, one limit). The
	// canonical path is limited; the exclusion form normalizes to it.
	code, body = do(protectedResources)
	if code != http.StatusTooManyRequests {
		t.Fatalf("canonical %s was not limited: status %d body %q, upstream saw %v",
			protectedResources, code, body, upstream.targets())
	}
	code, body = do("/static/../resources/x/special")
	if body == bodyResources || code == http.StatusOK {
		t.Errorf("/static/../resources/x/special bypassed the limit: status %d body %q", code, body)
	}
	if got := upstream.servedCount(protectedResources); got != 0 {
		t.Errorf("upstream served %s %d times; the shared quota was already spent. request-targets: %v",
			protectedResources, got, upstream.targets())
	}

	code, body = do(protectedGeneric)
	if code != http.StatusOK || body != bodyGeneric {
		t.Fatalf("canonical generic route: status %d body %q, upstream saw %v",
			code, body, upstream.targets())
	}
	code, body = do("/generic/./resources/item")
	if body == bodyGeneric || code == http.StatusOK {
		t.Errorf("/generic/./resources/item bypassed the limit: status %d body %q", code, body)
	}
	if got := upstream.servedCount(protectedGeneric); got != 1 {
		t.Errorf("upstream served %s %d times; limit is 1. request-targets: %v",
			protectedGeneric, got, upstream.targets())
	}
}
