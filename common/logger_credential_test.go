package common

import (
	"bufio"
	"bytes"
	"net/http"
	"os"
	"strings"
	"testing"
)

// Credential header values are obvious placeholders. The log must not contain
// them. Authorization is already omitted; Cookie, Proxy-Authorization, custom
// API-key headers, and any other header that is not an explicit non-secret
// allow-list entry have to be omitted the same way.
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

func requestWithSecretHeaders(t *testing.T) *http.Request {
	t.Helper()
	raw := "GET /resources/special HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Accept: text/plain\r\n" +
		"Cookie: " + placeholderCookieOne + "\r\n" +
		"Cookie: " + placeholderCookieTwo + "\r\n" +
		"Authorization: " + placeholderAuthorization + "\r\n" +
		"Proxy-Authorization: " + placeholderProxyAuthorization + "\r\n" +
		"X-Api-Key: " + placeholderAPIKey + "\r\n" +
		"X-Api-Token: " + placeholderAPIToken + "\r\n" +
		"X-Unlisted-Secret: " + placeholderUnlistedHeaderValue + "\r\n" +
		"\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	req.RemoteAddr = "192.0.2.1:1234"
	return req
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	Log.SetOutput(buf)
	t.Cleanup(func() {
		Log.SetOutput(os.Stderr)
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

// TestConcatWithRequestOmitsSecretHeaderValues is the shared copy used by every
// request log. The serialized kayvee line is what a log reader receives.
func TestConcatWithRequestOmitsSecretHeaderValues(t *testing.T) {
	req := HTTPToSphinxRequest(requestWithSecretHeaders(t))
	buf := captureLog(t)

	logged := ConcatWithRequest(M{"guid": "request-id"}, req)
	Log.InfoD("request-log", logged)

	if logged["path"] != "/resources/special" {
		t.Fatalf("path = %#v, want /resources/special", logged["path"])
	}
	if logged["method"] != "GET" {
		t.Fatalf("method = %#v, want GET", logged["method"])
	}
	if logged["remoteaddr"] != "192.0.2.1:1234" {
		t.Fatalf("remoteaddr = %#v, want 192.0.2.1:1234", logged["remoteaddr"])
	}

	text := buf.String()
	if !strings.Contains(text, "request-log") {
		t.Fatalf("expected kayvee event in log, got %s", text)
	}
	if !strings.Contains(text, "/resources/special") {
		t.Fatalf("expected path in log, got %s", text)
	}
	assertLogOmitsSecretHeaderValues(t, text)
}
