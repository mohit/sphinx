package daemon

import (
	"fmt"
	"io"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Clever/sphinx/config"
)

// Limits below are the retention contract for the in-memory bucket store.
// Distinct client keys must not accumulate for the life of the process:
// buckets whose reset time has passed have to be dropped even when the
// client never repeats that key, the store has to refuse to keep more than
// maxRetainedMemoryBuckets entries, and attacker-controlled header bytes
// must not be retained without a bound.
const (
	maxRetainedMemoryBuckets = 512
	maxRetainedKeyBytes      = 256 * 1024
)

func TestExpiredHeaderBucketsAreDiscarded(t *testing.T) {
	cases := []struct {
		name    string
		handler string
		keys    string
		matches string
		header  string
		value   func(int) string
	}{
		{
			name:    "authorization-basic",
			handler: "http",
			keys: `
      headers:
        names:
          - "Authorization"`,
			matches: `
      headers:
        match_any:
          - name: "Authorization"
            match: "Basic.*"`,
			header: "Authorization",
			value: func(i int) string {
				return fmt.Sprintf("Basic subject-%d-%s", i, strings.Repeat("k", 16*1024))
			},
		},
		{
			name:    "authorization-bearer-salted",
			handler: "http",
			keys: `
      headers:
        encrypt: "not-a-secret"
        names:
          - "Authorization"`,
			matches: `
      headers:
        match_any:
          - name: "Authorization"
            match: "Bearer.*"`,
			header: "Authorization",
			value: func(i int) string {
				return fmt.Sprintf("Bearer subject-%d-%s", i, strings.Repeat("k", 16*1024))
			},
		},
		{
			name:    "x-forwarded-for",
			handler: "http",
			keys: `
      headers:
        names:
          - "X-Forwarded-For"`,
			matches: `
      headers:
        match_any:
          - name: "X-Forwarded-For"`,
			header: "X-Forwarded-For",
			value: func(i int) string {
				return fmt.Sprintf("203.0.113.%d,%s", i, strings.Repeat("k", 16*1024))
			},
		},
		{
			name:    "httplogger-authorization",
			handler: "httplogger",
			keys: `
      headers:
        names:
          - "Authorization"`,
			matches: `
      headers:
        match_any:
          - name: "Authorization"
            match: "Basic.*"`,
			header: "Authorization",
			value: func(i int) string {
				return fmt.Sprintf("Basic subject-%d-%s", i, strings.Repeat("k", 16*1024))
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			yaml := fmt.Sprintf(`
proxy:
  handler: %s
  host: http://127.0.0.1:9
  listen: :6634
storage:
  type: memory
limits:
  per-header:
    interval: 1
    max: 20
    keys: %s
    matches: %s
`, tc.handler, tc.keys, tc.matches)
			srv, d := startMemoryProxy(t, yaml)
			client := &http.Client{Transport: &http.Transport{}}
			baseline := heapAlloc()

			const distinct = 24
			for i := 0; i < distinct; i++ {
				resp := sendProxyRequest(t, client, srv.URL+"/v1/items", tc.header, tc.value(i))
				if resp.StatusCode == http.StatusInternalServerError {
					t.Fatalf("request %d returned %d; rate limit path failed before a bucket could be stored", i, resp.StatusCode)
				}
			}
			count, _, found := memoryBuckets(d)
			if found && count < 1 {
				t.Fatal("distinct header values did not create a memory bucket; the request never reached the store")
			}

			time.Sleep(1500 * time.Millisecond)
			// A store that reaps inside Create still has to see one later operation.
			sendProxyRequest(t, client, srv.URL+"/v1/items", tc.header, tc.value(distinct))
			assertBucketsReclaimed(t, d, baseline)
		})
	}
}

func TestExpiredConnectionIPBucketsAreDiscarded(t *testing.T) {
	yaml := `
proxy:
  handler: http
  host: http://127.0.0.1:9
  listen: :6634
storage:
  type: memory
limits:
  per-connection:
    interval: 1
    max: 20
    keys:
      ip: ""
    matches:
      paths:
        match_any:
          - "/.*"
`
	srv, d := startMemoryProxy(t, yaml)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	baseline := heapAlloc()

	const distinct = 24
	for i := 0; i < distinct; i++ {
		resp := sendProxyRequest(t, client, srv.URL+"/v1/items", "", "")
		if resp.StatusCode == http.StatusInternalServerError {
			t.Fatalf("request %d returned %d", i, resp.StatusCode)
		}
	}
	count, _, found := memoryBuckets(d)
	if found && count < 2 {
		t.Fatalf("new connections did not create distinct ip buckets (remote port is part of the key); stored %d", count)
	}

	time.Sleep(1500 * time.Millisecond)
	sendProxyRequest(t, client, srv.URL+"/v1/items", "", "")
	assertBucketsReclaimed(t, d, baseline)
}

func TestDefaultConfigBoundsAuthorizationBuckets(t *testing.T) {
	conf := loadExampleConfig(t)
	if conf.Storage["type"] != "memory" {
		t.Fatalf("example.yaml storage type = %q, want memory", conf.Storage["type"])
	}
	srv, d := startMemoryProxyFromConfig(t, conf)
	baseline := heapAlloc()

	client := &http.Client{Transport: &http.Transport{}}
	const distinct = maxRetainedMemoryBuckets + 200
	for i := 0; i < distinct; i++ {
		// basic-simple matches Authorization: Basic and does not hash the value.
		resp := sendProxyRequest(t, client, srv.URL+"/v1/items", "Authorization", fmt.Sprintf("Basic subject-%d", i))
		if resp.StatusCode == http.StatusInternalServerError {
			t.Fatalf("request %d returned %d", i, resp.StatusCode)
		}
	}
	count, keyBytes, found := memoryBuckets(d)
	if !found {
		assertHeapWithin(t, heapAlloc(), baseline, "default basic-simple limit")
		return
	}
	if count < 1 {
		t.Fatal("default basic-simple limit did not store a bucket for a Basic Authorization value")
	}
	if count > maxRetainedMemoryBuckets {
		t.Fatalf("default memory store retained %d buckets (%d key bytes) for %d distinct Authorization values; cap is %d", count, keyBytes, distinct, maxRetainedMemoryBuckets)
	}
}

func TestDefaultConfigBoundsLargeAuthorizationKeys(t *testing.T) {
	conf := loadExampleConfig(t)
	srv, d := startMemoryProxyFromConfig(t, conf)
	baseline := heapAlloc()

	client := &http.Client{Transport: &http.Transport{}}
	const distinct = 40
	const pad = 16 * 1024
	for i := 0; i < distinct; i++ {
		// Unique padding forces a distinct bucket name when the header is stored raw.
		token := "Basic subject-" + strings.Repeat("k", pad) + fmt.Sprintf("-%d", i)
		resp := sendProxyRequest(t, client, srv.URL+"/v1/items", "Authorization", token)
		if resp.StatusCode == http.StatusInternalServerError {
			t.Fatalf("request %d returned %d", i, resp.StatusCode)
		}
	}

	count, keyBytes, found := memoryBuckets(d)
	if !found {
		assertHeapWithin(t, heapAlloc(), baseline, "large Authorization values")
		return
	}
	if count < 1 {
		t.Fatal("default basic-simple limit did not store a bucket for a Basic Authorization value")
	}
	if keyBytes > maxRetainedKeyBytes {
		t.Fatalf("memory store retained %d bytes of bucket key material across %d buckets; cap is %d bytes", keyBytes, count, maxRetainedKeyBytes)
	}
}

func TestDefaultConfigBoundsSaltedAuthorizationBuckets(t *testing.T) {
	conf := loadExampleConfig(t)
	srv, d := startMemoryProxyFromConfig(t, conf)
	baseline := heapAlloc()
	client := &http.Client{Transport: &http.Transport{}}

	// bearer-special hashes Authorization with a salt and still keys one bucket per value.
	// The path is excluded from basic-simple so only the salted limit matches.
	const distinct = maxRetainedMemoryBuckets + 200
	for i := 0; i < distinct; i++ {
		resp := sendProxyRequest(t, client, srv.URL+"/special/resources/item", "Authorization", fmt.Sprintf("Bearer subject-%d", i))
		if resp.StatusCode == http.StatusInternalServerError {
			t.Fatalf("request %d returned %d", i, resp.StatusCode)
		}
	}
	count, keyBytes, found := memoryBuckets(d)
	if !found {
		assertHeapWithin(t, heapAlloc(), baseline, "salted Authorization values")
		return
	}
	if count < 1 {
		t.Fatal("bearer-special did not store a bucket for a Bearer Authorization value")
	}
	if count > maxRetainedMemoryBuckets {
		t.Fatalf("salted Authorization values still retained %d buckets (%d key bytes); cap is %d", count, keyBytes, maxRetainedMemoryBuckets)
	}
}

func loadExampleConfig(t *testing.T) config.Config {
	t.Helper()
	conf, err := config.New("../example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return conf
}

func startMemoryProxy(t *testing.T, yaml string) (*httptest.Server, *daemon) {
	t.Helper()
	conf, err := config.LoadAndValidateYaml([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return startMemoryProxyFromConfig(t, conf)
}

func startMemoryProxyFromConfig(t *testing.T, conf config.Config) (*httptest.Server, *daemon) {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)

	conf.Proxy.Host = backend.URL
	d, err := New(conf)
	if err != nil {
		t.Fatal(err)
	}
	concrete := d.(*daemon)
	srv := httptest.NewServer(concrete)
	t.Cleanup(srv.Close)
	return srv, concrete
}

func sendProxyRequest(t *testing.T, client *http.Client, url, header, value string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if header != "" {
		req.Header.Set(header, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(ioutil.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// assertBucketsReclaimed fails while one-shot keys from the requests above are
// still stored after the limit interval. A replacement store that does not use
// the leakybucket memory map is held to the same byte cap.
func assertBucketsReclaimed(t *testing.T, d *daemon, baseline uint64) {
	t.Helper()
	count, keyBytes, found := memoryBuckets(d)
	if !found {
		assertHeapWithin(t, heapAlloc(), baseline, "expired buckets")
		return
	}
	if count > 1 {
		t.Fatalf("memory store still holds %d buckets (%d key bytes) after the limit interval; one-shot keys were not discarded", count, keyBytes)
	}
}

func assertHeapWithin(t *testing.T, got, baseline uint64, what string) {
	t.Helper()
	if got < baseline {
		return
	}
	growth := got - baseline
	if growth > maxRetainedKeyBytes {
		t.Fatalf("%s retained %d heap bytes after GC; cap is %d", what, growth, maxRetainedKeyBytes)
	}
}

func heapAlloc() uint64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// memoryBuckets walks the running proxy and sums entries in the in-memory
// leaky-bucket map. found is false when that map is no longer part of the
// handler, so a replacement store is judged by retained key bytes instead.
func memoryBuckets(d *daemon) (count int, keyBytes int, found bool) {
	seen := map[uintptr]struct{}{}
	var walk func(v reflect.Value, depth int)
	walk = func(v reflect.Value, depth int) {
		if !v.IsValid() || depth > 24 {
			return
		}
		switch v.Kind() {
		case reflect.Interface, reflect.Ptr:
			if v.IsNil() {
				return
			}
			if v.Kind() == reflect.Ptr {
				ptr := v.Pointer()
				if _, ok := seen[ptr]; ok {
					return
				}
				seen[ptr] = struct{}{}
			}
			walk(v.Elem(), depth+1)
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				walk(v.Field(i), depth+1)
			}
		case reflect.Slice, reflect.Array:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i), depth+1)
			}
		case reflect.Map:
			if v.IsNil() {
				return
			}
			ptr := v.Pointer()
			if ptr != 0 {
				if _, ok := seen[ptr]; ok {
					return
				}
				seen[ptr] = struct{}{}
			}
			if bucketMap(v) {
				found = true
				count += v.Len()
				for _, key := range v.MapKeys() {
					keyBytes += key.Len()
				}
				return
			}
			for _, key := range v.MapKeys() {
				walk(key, depth+1)
				walk(v.MapIndex(key), depth+1)
			}
		}
	}
	walk(reflect.ValueOf(d.handler), 0)
	return count, keyBytes, found
}

func bucketMap(v reflect.Value) bool {
	if v.Type().Key().Kind() != reflect.String {
		return false
	}
	elem := v.Type().Elem()
	if elem.Kind() == reflect.Ptr {
		elem = elem.Elem()
	}
	if elem.Kind() != reflect.Struct {
		return false
	}
	capacity, okCap := elem.FieldByName("capacity")
	remaining, okRem := elem.FieldByName("remaining")
	reset, okReset := elem.FieldByName("reset")
	if !okCap || !okRem || !okReset {
		return false
	}
	if capacity.Type.Kind() != reflect.Uint || remaining.Type.Kind() != reflect.Uint {
		return false
	}
	return reset.Type == reflect.TypeOf(time.Time{})
}
