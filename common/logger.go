package common

import (
	"gopkg.in/Clever/kayvee-go.v6/logger"

	"net/http"
	"strings"
)

// Log is a Kayvee.Logger singleton to be used in Sphinx
var Log logger.KayveeLogger

func init() {
	Log = logger.New("sphinx")
}

// M is an alias for map[String]interface{} to make log lines less painful to write.
type M map[string]interface{}

// RedactedHeaderValue replaces the value of request headers that are not in loggedHeaders.
const RedactedHeaderValue = "[REDACTED]"

// loggedHeaders are the only request headers whose values may be written to logs.
// Any other header can carry a credential (cookies, API keys, tokens), so only its
// name is logged. Keys must be in canonical form.
var loggedHeaders = map[string]bool{
	"Accept":            true,
	"Accept-Encoding":   true,
	"Accept-Language":   true,
	"Cache-Control":     true,
	"Connection":        true,
	"Content-Length":    true,
	"Content-Type":      true,
	"User-Agent":        true,
	"X-Forwarded-For":   true,
	"X-Forwarded-Proto": true,
	"X-Real-Ip":         true,
	"X-Request-Id":      true,
}

// omittedHeaders are credential headers that are left out of logs entirely.
var omittedHeaders = map[string]bool{
	"Authorization":       true,
	"Cookie":              true,
	"Proxy-Authorization": true,
}

// ConcatWithRequest concats the request to a given map[String]interface{} for use with Kayvee
func ConcatWithRequest(data M, req Request) M {
	var kvData = M{
		"path":       req["path"],
		"remoteaddr": req["remoteaddr"],
		"method":     req["method"],
	}
	headers, _ := req["headers"].(http.Header)
	for header, values := range headers {
		name := http.CanonicalHeaderKey(header)
		switch {
		case omittedHeaders[name]:
		case loggedHeaders[name]:
			kvData[name] = strings.Join(values, ";")
		default:
			kvData[name] = RedactedHeaderValue
		}
	}
	for key, val := range data {
		kvData[key] = val
	}

	return kvData
}
