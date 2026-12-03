package daemon

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Clever/sphinx/common"
	"github.com/Clever/sphinx/config"
	"github.com/Clever/sphinx/ratelimiter"
)

// TestConcurrentMemoryRequestsKeepOneBucket is the spec for the memory
// rate-limit store. It fails while that store shares an unsynchronized map
// across request goroutines, and it passes once every concurrent create
// inserts a bucket name at most once.
//
// Clients open many connections together. net/http serves each connection on
// its own goroutine, and both proxy handlers call Storage.Create. The
// follow-up request must observe every earlier add on the same bucket, so a
// fix that looks the name up and then inserts again still fails.
func TestConcurrentMemoryRequestsKeepOneBucket(t *testing.T) {
	if os.Getenv("SPHINX_MEMORY_RACE_CHILD") == "1" {
		exerciseConcurrentMemoryStore(t)
		fmt.Println("memory-race-ok")
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestConcurrentMemoryRequestsKeepOneBucket$", "-test.count=1", "-test.timeout=120s")
	cmd.Env = append(os.Environ(), "SPHINX_MEMORY_RACE_CHILD=1", "KAYVEE_LOG_LEVEL=critical")
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	err := cmd.Run()
	if err != nil || !bytes.Contains(output.Bytes(), []byte("memory-race-ok")) {
		t.Fatalf("concurrent requests against the memory store did not all land on one bucket\nerror: %v\n%s", err, failureSnippet(output.Bytes()))
	}
}

func exerciseConcurrentMemoryStore(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 4 {
		runtime.GOMAXPROCS(4)
	}

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()

	// Several fresh maps. Distinct names each write the map, which is the
	// crash window. Same-name bursts must account for every add.
	for _, handler := range []string{"http", "httplogger"} {
		for round := 0; round < 4; round++ {
			conf := memoryConfig(t, backend.URL, handler, 1000)
			proxy := startProxy(t, conf)
			distinct := burstRequests(t, proxy.URL, 64, func(i int) *http.Request {
				return newLimitedRequest(proxy.URL, "/limited/resource", fmt.Sprintf("Bearer %s-%d-%d", handler, round, i))
			})
			if handler == "http" {
				for i, resp := range distinct {
					if resp.StatusCode != http.StatusNoContent {
						t.Fatalf("%s status %d", handler, resp.StatusCode)
					}
					if got := headerRemaining(t, resp); got != 999 {
						t.Fatalf("%s distinct remaining[%d] = %d, want 999", handler, i, got)
					}
				}
			}
			proxy.Close()
		}
	}

	for round := 0; round < 4; round++ {
		conf := memoryConfig(t, backend.URL, "http", 1000)
		proxy := startProxy(t, conf)
		responses := burstRequests(t, proxy.URL, 32, func(i int) *http.Request {
			return newLimitedRequest(proxy.URL, "/limited/resource", "Bearer shared-bucket")
		})
		remainings := make([]int, len(responses))
		for i, resp := range responses {
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("status %d", resp.StatusCode)
			}
			remainings[i] = headerRemaining(t, resp)
		}
		assertOneBucket(t, remainings, 1000, 32)
		followUp := burstRequests(t, proxy.URL, 1, func(i int) *http.Request {
			return newLimitedRequest(proxy.URL, "/limited/resource", "Bearer shared-bucket")
		})
		if got := headerRemaining(t, followUp[0]); got != 1000-32-1 {
			t.Fatalf("round %d follow-up remaining = %d, want %d", round, got, 1000-32-1)
		}
		proxy.Close()
	}

	// Same store operations the handlers call, with less scheduling slack
	// before Create so a check-then-insert cannot pass by luck.
	// Requests are built before the goroutines are released. Only Add, which
	// calls Storage.Create, runs inside the race window.
	for round := 0; round < 4; round++ {
		conf := memoryConfig(t, backend.URL, "http", 1000)
		rl := newLimiter(t, conf)
		distinctReqs := make([]common.Request, 64)
		for i := range distinctReqs {
			distinctReqs[i] = sphinxRequest(fmt.Sprintf("Bearer direct-%d-%d", round, i))
		}
		for i, got := range concurrentAdds(t, rl, distinctReqs) {
			if got != 999 {
				t.Fatalf("direct distinct remaining[%d] = %d, want 999", i, got)
			}
		}
		sharedReqs := make([]common.Request, 64)
		for i := range sharedReqs {
			sharedReqs[i] = sphinxRequest("Bearer direct-shared")
		}
		assertOneBucket(t, concurrentAdds(t, rl, sharedReqs), 1000, len(sharedReqs))
		follow := concurrentAdds(t, rl, []common.Request{sphinxRequest("Bearer direct-shared")})
		if follow[0] != 1000-len(sharedReqs)-1 {
			t.Fatalf("direct follow-up remaining = %d, want %d", follow[0], 1000-len(sharedReqs)-1)
		}
	}

	// example.yaml is the default config file and selects this memory store.
	example, err := config.New("../example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	example.Proxy.Host = backend.URL
	example.Proxy.Handler = "http"
	assertExampleLimitApplies(t, example)
	for _, handler := range []string{"http", "httplogger"} {
		for round := 0; round < 2; round++ {
			example.Proxy.Handler = handler
			proxy := startProxy(t, example)
			burstRequests(t, proxy.URL, 32, func(i int) *http.Request {
				return newLimitedRequest(proxy.URL, "/generic/resources/item", "")
			})
			burstRequests(t, proxy.URL, 32, func(i int) *http.Request {
				return newLimitedRequest(proxy.URL, "/resources/item", fmt.Sprintf("Bearer example-%s-%d-%d", handler, round, i))
			})
			proxy.Close()
		}
	}
}

func assertExampleLimitApplies(t *testing.T, conf config.Config) {
	t.Helper()
	proxy := startProxy(t, conf)
	defer proxy.Close()
	resp := burstRequests(t, proxy.URL, 1, func(i int) *http.Request {
		return newLimitedRequest(proxy.URL, "/generic/resources/item", "")
	})[0]
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("example.yaml status %d", resp.StatusCode)
	}
	if got := resp.Header["X-Ratelimit-Bucket"]; len(got) != 1 || got[0] != "global-limit" {
		t.Fatalf("example.yaml buckets = %v, want [global-limit]", got)
	}
	if got := headerRemaining(t, resp); got != 499 {
		t.Fatalf("example.yaml remaining = %d, want 499", got)
	}
}

func memoryConfig(t *testing.T, host, handler string, max int) config.Config {
	t.Helper()
	raw := fmt.Sprintf(`
proxy:
  handler: %s
  host: %s
  listen: :6634
  allow-on-error: No
storage:
  type: memory
limits:
  shared:
    interval: 3600
    max: %d
    keys:
      headers:
        names:
          - Authorization
    matches:
      headers:
        match_any:
          - name: Authorization
            match: ".*"
      paths:
        match_any:
          - "/limited/.*"
`, handler, host, max)
	conf, err := config.LoadAndValidateYaml([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return conf
}

func newLimiter(t *testing.T, conf config.Config) ratelimiter.RateLimiter {
	t.Helper()
	rl, err := ratelimiter.New(conf)
	if err != nil {
		t.Fatal(err)
	}
	return rl
}

func startProxy(t *testing.T, conf config.Config) *httptest.Server {
	t.Helper()
	d, err := New(conf)
	if err != nil {
		t.Fatal(err)
	}
	handler, ok := d.(http.Handler)
	if !ok {
		t.Fatal("daemon does not serve HTTP")
	}
	return httptest.NewServer(handler)
}

func sphinxRequest(authorization string) common.Request {
	return common.Request{
		"path": "/limited/resource",
		"headers": http.Header{
			"Authorization": []string{authorization},
		},
		"remoteaddr": "127.0.0.1:1",
		"method":     "GET",
	}
}

func newLimitedRequest(proxyURL, path, authorization string) *http.Request {
	req, err := http.NewRequest(http.MethodGet, proxyURL+path, nil)
	if err != nil {
		panic(err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	req.Close = true
	return req
}

func burstRequests(t *testing.T, proxyURL string, n int, makeReq func(i int) *http.Request) []*http.Response {
	t.Helper()
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives:     true,
			MaxIdleConnsPerHost:   -1,
			ResponseHeaderTimeout: 3 * time.Second,
		},
	}
	reqs := make([]*http.Request, n)
	for i := range reqs {
		reqs[i] = makeReq(i)
	}
	responses := make([]*http.Response, n)
	errs := make([]error, n)
	runTogether(n, func(i int) {
		resp, err := client.Do(reqs[i])
		if err != nil {
			errs[i] = err
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		responses[i] = resp
	})
	for i, err := range errs {
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	return responses
}

func concurrentAdds(t *testing.T, rl ratelimiter.RateLimiter, reqs []common.Request) []int {
	t.Helper()
	remainings := make([]int, len(reqs))
	errs := make([]error, len(reqs))
	var ready int32
	var start int32
	var wg sync.WaitGroup
	for i := range reqs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			atomic.AddInt32(&ready, 1)
			for atomic.LoadInt32(&start) == 0 {
			}
			statuses, err := rl.Add(reqs[i])
			if err != nil {
				errs[i] = err
				return
			}
			if len(statuses) != 1 {
				errs[i] = fmt.Errorf("got %d limit statuses, want 1", len(statuses))
				return
			}
			remainings[i] = int(statuses[0].Remaining)
		}(i)
	}
	for atomic.LoadInt32(&ready) < int32(len(reqs)) {
	}
	atomic.StoreInt32(&start, 1)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("add %d: %v", i, err)
		}
	}
	return remainings
}

func runTogether(n int, fn func(i int)) {
	var ready int32
	var start int32
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			atomic.AddInt32(&ready, 1)
			for atomic.LoadInt32(&start) == 0 {
				runtime.Gosched()
			}
			fn(i)
		}(i)
	}
	for atomic.LoadInt32(&ready) < int32(n) {
		runtime.Gosched()
	}
	atomic.StoreInt32(&start, 1)
	wg.Wait()
}

func headerRemaining(t *testing.T, resp *http.Response) int {
	t.Helper()
	vals := resp.Header["X-Ratelimit-Remaining"]
	if len(vals) != 1 {
		t.Fatalf("X-Ratelimit-Remaining = %v, want one value", vals)
	}
	got, err := strconv.Atoi(vals[0])
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func assertOneBucket(t *testing.T, remainings []int, max, n int) {
	t.Helper()
	seen := map[int]int{}
	for _, remaining := range remainings {
		seen[remaining]++
	}
	for used := 1; used <= n; used++ {
		want := max - used
		if seen[want] != 1 {
			t.Fatalf("remaining %d seen %d times, want 1; values %v", want, seen[want], remainings)
		}
	}
}

func failureSnippet(output []byte) string {
	const max = 2500
	if idx := bytes.Index(output, []byte("fatal error:")); idx >= 0 {
		end := idx + max
		if end > len(output) {
			end = len(output)
		}
		return string(output[idx:end])
	}
	if len(output) > max {
		return string(output[len(output)-max:])
	}
	return string(output)
}
