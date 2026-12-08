package daemon

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// clientOrigin is the scheme and host a client used to reach Sphinx. URLs the
// upstream returns that name the upstream host are rewritten to it.
type clientOrigin struct {
	scheme string
	host   string
}

type clientOriginKey struct{}

// withClientOrigin records the client's origin on the request before it is
// proxied. Requests without a Host header are given the address the client
// connected to, because an empty req.Host makes the transport send the
// upstream host instead.
func withClientOrigin(proxy http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		host := req.Host
		if host == "" {
			if addr, ok := req.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
				host = addr.String()
			}
		}
		if host == "" {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}

		scheme := "http"
		if req.TLS != nil {
			scheme = "https"
		}
		if proto := strings.ToLower(req.Header.Get("X-Forwarded-Proto")); proto == "http" || proto == "https" {
			scheme = proto
		}

		origin := clientOrigin{scheme: scheme, host: host}
		outreq := req.WithContext(context.WithValue(req.Context(), clientOriginKey{}, origin))
		outreq.Host = host
		proxy.ServeHTTP(rw, outreq)
	})
}

var (
	linkTargetRegex = regexp.MustCompile(`<([^>]*)>`)
	refreshURLRegex = regexp.MustCompile(`(?i)(\burl\s*=\s*['"]?)([^'"\s]+)`)
)

// rewriteUpstreamURLs returns a ReverseProxy.ModifyResponse func that points
// absolute URLs naming the upstream host back at the host the client used.
func rewriteUpstreamURLs(upstreamHostname string) func(*http.Response) error {
	return func(resp *http.Response) error {
		if resp.Request == nil {
			return nil
		}
		origin, ok := resp.Request.Context().Value(clientOriginKey{}).(clientOrigin)
		if !ok {
			return nil
		}
		rewrite := func(raw string) string {
			return origin.rewrite(raw, upstreamHostname)
		}

		for _, name := range []string{"Location", "Content-Location"} {
			values := resp.Header[name]
			for i, v := range values {
				values[i] = rewrite(v)
			}
		}
		links := resp.Header["Link"]
		for i, v := range links {
			links[i] = linkTargetRegex.ReplaceAllStringFunc(v, func(m string) string {
				return "<" + rewrite(m[1:len(m)-1]) + ">"
			})
		}
		refreshes := resp.Header["Refresh"]
		for i, v := range refreshes {
			refreshes[i] = refreshURLRegex.ReplaceAllStringFunc(v, func(m string) string {
				parts := refreshURLRegex.FindStringSubmatch(m)
				return parts[1] + rewrite(parts[2])
			})
		}
		return nil
	}
}

// rewrite replaces the authority of raw with the client's host when raw is an
// absolute or scheme-relative URL whose hostname is the upstream's. The port
// is ignored when matching so no variant of the upstream name is passed on.
func (o clientOrigin) rewrite(raw, upstreamHostname string) string {
	trimmed := strings.TrimSpace(raw)
	sep := strings.Index(trimmed, "//")
	if sep < 0 {
		return raw
	}
	scheme := trimmed[:sep]
	if scheme != "" && !isURLScheme(scheme) {
		return raw
	}
	rest := trimmed[sep+2:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if !sameHostname(authorityHostname(rest[:end]), upstreamHostname) {
		return raw
	}

	switch strings.ToLower(scheme) {
	case "http:", "https:":
		scheme = o.scheme + ":"
	}
	return scheme + "//" + o.host + rest[end:]
}

// isURLScheme reports whether s is a URL scheme followed by ':' (RFC 3986 3.1).
func isURLScheme(s string) bool {
	if len(s) < 2 || s[len(s)-1] != ':' {
		return false
	}
	for i, c := range s[:len(s)-1] {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z':
		case i > 0 && ('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return true
}

func authorityHostname(authority string) string {
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	if unescaped, err := url.PathUnescape(authority); err == nil {
		authority = unescaped
	}
	if strings.HasPrefix(authority, "[") {
		if end := strings.Index(authority, "]"); end >= 0 {
			return authority[1:end]
		}
		return authority[1:]
	}
	if colon := strings.LastIndex(authority, ":"); colon >= 0 {
		return authority[:colon]
	}
	return authority
}

func sameHostname(a, b string) bool {
	a = strings.TrimSuffix(a, ".")
	b = strings.TrimSuffix(b, ".")
	return a != "" && strings.EqualFold(a, b)
}
