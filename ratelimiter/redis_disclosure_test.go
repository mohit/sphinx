package ratelimiter_test

import (
	"bufio"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Clever/sphinx/config"
	"github.com/Clever/sphinx/handlers"
	"github.com/Clever/sphinx/ratelimiter"
)

const redisPassword = "PLACEHOLDER_REDIS_PASSWORD"

// redisStub speaks the subset of RESP that leakybucket's Redis storage sends:
// PING, GET, INCRBY, PEXPIRE, and PTTL. Replies follow that client's reads.
// Keys are recorded as the client transmitted them.
type redisStub struct {
	ln     net.Listener
	mu     sync.Mutex
	cmds   [][]string
	counts map[string]int
}

func startRedisStub(t *testing.T) *redisStub {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &redisStub{ln: ln, counts: map[string]int{}}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *redisStub) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		args, err := readRESPArray(r)
		if err != nil {
			return
		}
		reply := s.handle(args)
		if _, err := conn.Write(reply); err != nil {
			return
		}
	}
}

func (s *redisStub) handle(args []string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := append([]string(nil), args...)
	s.cmds = append(s.cmds, copied)
	if len(args) == 0 {
		return []byte("-ERR empty\r\n")
	}
	switch strings.ToUpper(args[0]) {
	case "PING":
		return []byte("+PONG\r\n")
	case "AUTH":
		return []byte("+OK\r\n")
	case "GET":
		if len(args) < 2 {
			return []byte("-ERR\r\n")
		}
		n, ok := s.counts[args[1]]
		if !ok {
			return []byte("$-1\r\n")
		}
		return []byte(fmt.Sprintf(":%d\r\n", n))
	case "INCRBY":
		if len(args) < 3 {
			return []byte("-ERR\r\n")
		}
		delta, err := strconv.Atoi(args[2])
		if err != nil {
			return []byte("-ERR\r\n")
		}
		s.counts[args[1]] += delta
		return []byte(fmt.Sprintf(":%d\r\n", s.counts[args[1]]))
	case "PEXPIRE":
		return []byte(":1\r\n")
	case "PTTL":
		return []byte(":60000\r\n")
	default:
		return []byte("-ERR unknown\r\n")
	}
}

func (s *redisStub) commands() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]string, len(s.cmds))
	for i, cmd := range s.cmds {
		out[i] = append([]string(nil), cmd...)
	}
	return out
}

func (s *redisStub) keyArgs() []string {
	var keys []string
	for _, cmd := range s.commands() {
		if len(cmd) < 2 {
			continue
		}
		switch strings.ToUpper(cmd[0]) {
		case "GET", "INCRBY", "PEXPIRE", "PTTL":
			keys = append(keys, cmd[1])
		}
	}
	return keys
}

func readRESPArray(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" || line[0] != '*' {
		return nil, fmt.Errorf("expected array, got %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hdr = strings.TrimRight(hdr, "\r\n")
		if hdr == "" || hdr[0] != '$' {
			return nil, fmt.Errorf("expected bulk string, got %q", hdr)
		}
		sz, err := strconv.Atoi(hdr[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:sz]))
	}
	return args, nil
}

func TestProxyPersistsRawAuthorizationInRedis(t *testing.T) {
	stub := startRedisStub(t)
	host, port, err := net.SplitHostPort(stub.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	data, err := ioutil.ReadFile("../example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadYaml(data)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Storage = map[string]string{
		"type":     "redis",
		"host":     host,
		"port":     port,
		"password": redisPassword,
	}
	limiter, err := ratelimiter.New(cfg)
	if err != nil {
		t.Fatalf("ratelimiter.New: %v; commands: %s", err, commandNames(stub.commands()))
	}

	proxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	httpLimiter := handlers.NewHTTPLimiter(limiter, proxy, false)
	httpLogger := handlers.NewHTTPLogger(limiter, proxy)

	requests := []struct {
		handler http.Handler
		path    string
		value   string
	}{
		{httpLimiter, "/generic/resources/item", "Basic PLACEHOLDER_BASIC"},
		{httpLimiter, "/special/resources/item", "Basic PLACEHOLDER_BASIC_SPECIAL"},
		{httpLogger, "/generic/resources/other", "bearer PLACEHOLDER_BEARER"},
	}
	for _, tc := range requests {
		status := serve(tc.handler, tc.path, func(h http.Header) {
			h.Set("Authorization", tc.value)
		})
		if status >= 500 && !keysContainRaw(stub.keyArgs()) {
			t.Fatalf("handler status %d and redis received no rate-limit key; commands: %s", status, commandNames(stub.commands()))
		}
	}
	// Repeat a request. The same client must keep a single bucket.
	firstKeys := append([]string(nil), stub.keyArgs()...)
	status := serve(httpLimiter, "/generic/resources/item", func(h http.Header) {
		h.Set("Authorization", "Basic PLACEHOLDER_BASIC")
	})
	if status >= 500 {
		t.Fatalf("repeat request status %d; commands: %s", status, commandNames(stub.commands()))
	}

	raw := []string{"PLACEHOLDER_BASIC", "PLACEHOLDER_BASIC_SPECIAL", "PLACEHOLDER_BEARER"}
	for _, key := range stub.keyArgs() {
		for _, secret := range raw {
			if strings.Contains(key, secret) {
				t.Errorf("redis key contains the raw Authorization value %q", secret)
			}
		}
	}
	if !sawAuth(stub.commands(), redisPassword) {
		t.Errorf("redis client never sent AUTH for storage.password; commands: %s", commandNames(stub.commands()))
	}
	if !sameKeySet(firstKeys, stub.keyArgs()) {
		t.Errorf("repeating the same Authorization request changed the redis key set from %d keys to %d", len(uniqueStrings(firstKeys)), len(uniqueStrings(stub.keyArgs())))
	}
	assertLimitFired(t, stub.keyArgs(), "basic-simple", "basic-special", "bearer-simple")
}

func TestDistinctHeaderValuesUseDistinctRedisKeys(t *testing.T) {
	stub := startRedisStub(t)
	host, port, err := net.SplitHostPort(stub.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadYaml([]byte(fmt.Sprintf(`
proxy:
  handler: http
  host: http://proxy.example.com
  listen: :8080
storage:
  type: redis
  host: %s
  port: "%s"
  password: %s
limits:
  clients:
    interval: 15
    max: 20
    keys:
      headers:
        encrypt: ""
        names:
          - "X-Api-Key"
          - "Authorization"
      ip: ""
`, host, port, redisPassword)))
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := ratelimiter.New(cfg)
	if err != nil {
		t.Fatalf("ratelimiter.New: %v; commands: %s", err, commandNames(stub.commands()))
	}
	handler := handlers.NewHTTPLimiter(limiter, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), false)

	send := func(apiKey, authorization string) []string {
		before := len(stub.commands())
		status := serve(handler, "/v1/items", func(h http.Header) {
			h.Set("X-Api-Key", apiKey)
			h.Set("Authorization", authorization)
		})
		if status >= 500 {
			t.Fatalf("status %d; commands: %s", status, commandNames(stub.commands()))
		}
		var wrote []string
		for _, cmd := range stub.commands()[before:] {
			if len(cmd) >= 2 && strings.EqualFold(cmd[0], "INCRBY") {
				wrote = append(wrote, cmd[1])
			}
		}
		return wrote
	}

	first := send("PLACEHOLDER_API_KEY", "PLACEHOLDER_AUTHORIZATION")
	again := send("PLACEHOLDER_API_KEY", "PLACEHOLDER_AUTHORIZATION")
	other := send("PLACEHOLDER_API_KEY_OTHER", "PLACEHOLDER_AUTHORIZATION_OTHER")
	secrets := []string{
		"PLACEHOLDER_API_KEY",
		"PLACEHOLDER_API_KEY_OTHER",
		"PLACEHOLDER_AUTHORIZATION",
		"PLACEHOLDER_AUTHORIZATION_OTHER",
	}
	for _, key := range stub.keyArgs() {
		for _, secret := range secrets {
			if strings.Contains(key, secret) {
				t.Errorf("redis key contains the raw header value %q", secret)
			}
		}
	}
	if len(first) == 0 || len(again) == 0 || len(other) == 0 {
		t.Fatal("redis INCRBY was not called for a header limit")
	}
	if !sameKeySet(first, again) {
		t.Error("the same header values wrote different redis keys")
	}
	if sameKeySet(first, other) {
		t.Error("different header values share a redis key")
	}
	if !sawAuth(stub.commands(), redisPassword) {
		t.Errorf("redis client never sent AUTH for storage.password; commands: %s", commandNames(stub.commands()))
	}
}

func TestRedisPasswordIsUsedWhenHeaderSaltIsSet(t *testing.T) {
	stub := startRedisStub(t)
	host, port, err := net.SplitHostPort(stub.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadYaml([]byte(fmt.Sprintf(`
proxy:
  handler: http
  host: http://proxy.example.com
  listen: :8080
storage:
  type: redis
  host: %s
  port: "%s"
  password: %s
limits:
  clients:
    interval: 15
    max: 5
    keys:
      headers:
        encrypt: "PLACEHOLDER_SALT"
        names:
          - "Authorization"
`, host, port, redisPassword)))
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := ratelimiter.New(cfg)
	if err != nil {
		t.Fatalf("ratelimiter.New: %v; commands: %s", err, commandNames(stub.commands()))
	}
	handler := handlers.NewHTTPLimiter(limiter, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), false)
	status := serve(handler, "/v1/items", func(h http.Header) {
		h.Set("Authorization", "PLACEHOLDER_AUTHORIZATION")
	})
	if status >= 500 {
		t.Fatalf("status %d; commands: %s", status, commandNames(stub.commands()))
	}
	if !sawAuth(stub.commands(), redisPassword) {
		t.Fatalf("storage.password was not sent to redis as AUTH; commands: %s", commandNames(stub.commands()))
	}
}

func serve(handler http.Handler, path string, set func(http.Header)) int {
	req := httptest.NewRequest(http.MethodGet, "http://upstream.example"+path, nil)
	set(req.Header)
	req.RemoteAddr = "203.0.113.10:4242"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr.Code
}

func keysContainRaw(keys []string) bool {
	for _, key := range keys {
		if strings.Contains(key, "PLACEHOLDER_") {
			return true
		}
	}
	return false
}

func sawAuth(cmds [][]string, password string) bool {
	for _, cmd := range cmds {
		if len(cmd) >= 2 && strings.EqualFold(cmd[0], "AUTH") {
			for _, arg := range cmd[1:] {
				if arg == password {
					return true
				}
			}
		}
	}
	return false
}

func assertLimitFired(t *testing.T, keys []string, limits ...string) {
	t.Helper()
	for _, limit := range limits {
		found := false
		for _, key := range keys {
			if strings.Contains(key, limit) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no redis key was written for limit %s", limit)
		}
	}
}

func sameKeySet(a, b []string) bool {
	left := uniqueStrings(a)
	right := uniqueStrings(b)
	if len(left) != len(right) {
		return false
	}
	seen := map[string]int{}
	for _, key := range left {
		seen[key]++
	}
	for _, key := range right {
		seen[key]--
		if seen[key] < 0 {
			return false
		}
	}
	return true
}

func uniqueStrings(values []string) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func commandNames(cmds [][]string) string {
	names := make([]string, 0, len(cmds))
	for _, cmd := range cmds {
		if len(cmd) == 0 {
			names = append(names, "?")
			continue
		}
		names = append(names, cmd[0])
	}
	return strings.Join(names, " ")
}
