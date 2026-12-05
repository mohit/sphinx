package common

import (
	"net/http"
	"strings"
)

// IsAuthorizationHeader reports whether the named header carries credentials
// that start with an HTTP auth-scheme (RFC 9110 section 11). The scheme token
// is case-insensitive and is separated from the credentials by one or more
// spaces, so one credential can be spelled many ways on the wire.
func IsAuthorizationHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Authorization", "Proxy-Authorization":
		return true
	}
	return false
}

// SplitAuthorization splits an Authorization header value into its scheme and
// the credentials that follow, dropping the whitespace around and between
// them. ok is false when the value does not start with a valid scheme token.
func SplitAuthorization(value string) (scheme, credentials string, ok bool) {
	value = strings.Trim(value, " \t")
	end := strings.IndexAny(value, " \t")
	if end < 0 {
		end = len(value)
	}
	scheme = value[:end]
	if scheme == "" {
		return "", "", false
	}
	for i := 0; i < len(scheme); i++ {
		if !isTokenChar(scheme[i]) {
			return "", "", false
		}
	}
	return scheme, strings.TrimLeft(value[end:], " \t"), true
}

// JoinAuthorization builds an Authorization header value from a scheme and
// credentials, separated by a single space.
func JoinAuthorization(scheme, credentials string) string {
	if credentials == "" {
		return scheme
	}
	return scheme + " " + credentials
}

// CanonicalAuthScheme returns scheme with its first letter in upper case and
// the rest in lower case, the way RFC 9110 spells Basic, Bearer and Digest.
func CanonicalAuthScheme(scheme string) string {
	if scheme == "" {
		return scheme
	}
	return strings.ToUpper(scheme[:1]) + strings.ToLower(scheme[1:])
}

// CanonicalAuthorization rewrites an Authorization header value so that every
// equivalent spelling of the same credential yields the same string: the
// scheme is canonically capitalized and followed by a single space. The
// credentials themselves are case-sensitive and are left unchanged.
func CanonicalAuthorization(value string) string {
	scheme, credentials, ok := SplitAuthorization(value)
	if !ok {
		return value
	}
	return JoinAuthorization(CanonicalAuthScheme(scheme), credentials)
}

// isTokenChar reports whether c is an RFC 9110 tchar.
func isTokenChar(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}
