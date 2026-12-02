package common

import (
	"errors"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IsCredentialsHeader reports whether the named header carries
// `auth-scheme [ 1*SP ( token68 / #auth-param ) ]` credentials (RFC 7235).
func IsCredentialsHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Authorization", "Proxy-Authorization":
		return true
	}
	return false
}

// isHeaderSpace reports whether the rune r of the given encoded size, starting
// with byte b, separates words for common upstream header parsers: Unicode
// white space, and the single bytes 0x85 and 0xA0 that Latin-1 decoders read
// as white space.
func isHeaderSpace(r rune, size int, b byte) bool {
	if r == utf8.RuneError && size == 1 {
		return b == 0x85 || b == 0xA0
	}
	return unicode.IsSpace(r)
}

// HeaderFields splits a header value around runs of white space.
func HeaderFields(value string) []string {
	fields := []string{}
	start := -1
	for i := 0; i < len(value); {
		r, size := utf8.DecodeRuneInString(value[i:])
		if isHeaderSpace(r, size, value[i]) {
			if start >= 0 {
				fields = append(fields, value[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
		i += size
	}
	if start >= 0 {
		fields = append(fields, value[start:])
	}
	return fields
}

// TrimHeaderSpace removes leading and trailing white space from a header value.
func TrimHeaderSpace(value string) string {
	for len(value) > 0 {
		r, size := utf8.DecodeRuneInString(value)
		if !isHeaderSpace(r, size, value[0]) {
			break
		}
		value = value[size:]
	}
	for len(value) > 0 {
		r, size := utf8.DecodeLastRuneInString(value)
		if !isHeaderSpace(r, size, value[len(value)-size]) {
			break
		}
		value = value[:len(value)-size]
	}
	return value
}

// foldRune maps every rune of a simple case-folding orbit to one
// representative, the orbit's lowercase ASCII letter when it has one, so that
// strings equal under strings.EqualFold fold to the same string.
func foldRune(r rune) rune {
	rep := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < rep {
			rep = f
		}
	}
	if rep < utf8.RuneSelf {
		return unicode.ToLower(rep)
	}
	return rep
}

// FoldScheme returns the case-insensitive form of an auth-scheme.
func FoldScheme(scheme string) string {
	return strings.Map(foldRune, scheme)
}

func isToken68(s string) bool {
	s = strings.TrimRight(s, "=")
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			strings.IndexByte("-._~+/", c) >= 0) {
			return false
		}
	}
	return true
}

// ErrAmbiguousCredentials is returned for credentials that upstream parsers
// could read as different values.
var ErrAmbiguousCredentials = errors.New("credentials have more than one token")

// CanonicalHeaderValue returns the form of a single header field value that
// identifies a caller. White space is trimmed, and for credentials headers
// the auth-scheme is case-folded and separated from the credentials by one
// space.
func CanonicalHeaderValue(name, value string) (string, error) {
	if !IsCredentialsHeader(name) {
		return TrimHeaderSpace(value), nil
	}
	fields := HeaderFields(value)
	if len(fields) < 2 {
		return strings.Join(fields, ""), nil
	}
	scheme := FoldScheme(fields[0])
	credentials := fields[1:]
	// Basic and Bearer credentials are exactly one token68 (RFC 7617, RFC 6750),
	// as is any credential that starts with one. Anything after it, including
	// a comma-separated second value, could be what the upstream reads, so it
	// cannot be ignored or folded into the key.
	first := credentials[0]
	if i := strings.IndexByte(first, ','); i >= 0 {
		first = first[:i]
	}
	token68 := scheme == "basic" || scheme == "bearer" || isToken68(first)
	if token68 && (len(credentials) > 1 || first != credentials[0]) {
		return "", ErrAmbiguousCredentials
	}
	return scheme + " " + strings.Join(credentials, " "), nil
}
