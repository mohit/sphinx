package common

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v1"
)

// Request contains any info necessary to ratelimit a request
type Request map[string]interface{}

// InSlice tests whether or not a string exists in a slice of strings
func InSlice(a string, list []string) bool {
	for _, b := range list {
		if b == a {
			return true
		}
	}
	return false
}

// ReMarshal parses interface{} into concrete types
func ReMarshal(config interface{}, target interface{}) error {
	data, err := yaml.Marshal(config)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, target)
}

// HTTPToSphinxRequest converts an http.Request to a Request
func HTTPToSphinxRequest(r *http.Request) Request {
	return map[string]interface{}{
		"path":       r.URL.Path,
		"headers":    r.Header,
		"remoteaddr": r.RemoteAddr,
		"method":     r.Method,
	}
}

// IsCleanPath reports whether p is already in the canonical form that
// path.Clean produces, ignoring a single trailing slash, and has no dot
// segment hidden behind a path parameter (such as "..;x"). Upstream servers
// resolve dot segments and repeated slashes before routing, so a limit
// evaluated on a path that is not clean may not apply to the route the
// upstream serves.
func IsCleanPath(p string) bool {
	if p == "" {
		return true
	}
	cleaned := path.Clean(p)
	if cleaned != p && (cleaned == "/" || cleaned+"/" != p) {
		return false
	}
	for _, segment := range strings.Split(p, "/") {
		if i := strings.IndexByte(segment, ';'); i >= 0 {
			segment = segment[:i]
		}
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// Hash hashes a string based on the given salt
func Hash(str, salt string) string {
	if salt == "" {
		return str
	}
	hash := hmac.New(sha256.New, []byte(salt))
	hash.Write([]byte(str))
	return base64.StdEncoding.EncodeToString(hash.Sum(nil))
}

// SortedKeys returns a sorted slice of map keys
func SortedKeys(obj map[string]interface{}) []string {
	// use make so as to prevent re-allocation
	keys := make([]string, len(obj))
	i := 0
	for k := range obj {
		keys[i] = k
		i++
	}
	sort.Strings(keys)
	return keys
}
