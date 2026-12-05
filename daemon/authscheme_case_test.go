package daemon

import (
	"encoding/base64"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Clever/sphinx/config"
)

// recordingUpstream is the stand-in for the configured origin. It records the
// Authorization value Sphinx actually forwards. Scheme acceptance uses
// net/http Request.BasicAuth, which compares the scheme with EqualFold.
type recordingUpstream struct {
	mu   sync.Mutex
	seen []forwardedAuth
}

type forwardedAuth struct {
	path      string
	auth      string
	basicOK   bool
	basicUser string
}

func (u *recordingUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user, _, ok := r.BasicAuth()
	u.mu.Lock()
	u.seen = append(u.seen, forwardedAuth{
		path:      r.URL.Path,
		auth:      r.Header.Get("Authorization"),
		basicOK:   ok,
		basicUser: user,
	})
	u.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (u *recordingUpstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.seen)
}

func (u *recordingUpstream) last() forwardedAuth {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.seen[len(u.seen)-1]
}

// proxyFixture is the shipped daemon handler chain: config load, rate limiter,
// and reverse proxy. Requests are handed to ServeHTTP with a fixed RemoteAddr
// so an IP bucket key stays stable, the same way one kept-alive client would.
type proxyFixture struct {
	t        *testing.T
	daemon   *daemon
	upstream *recordingUpstream
}

func newProxyFixture(t *testing.T, conf config.Config) *proxyFixture {
	t.Helper()
	upstream := &recordingUpstream{}
	origin := httptest.NewServer(upstream)
	t.Cleanup(origin.Close)

	conf.Proxy.Host = origin.URL
	d := &daemon{}
	if err := d.LoadConfig(conf); err != nil {
		t.Fatalf("load config: %v", err)
	}
	return &proxyFixture{t: t, daemon: d, upstream: upstream}
}

func loadExampleConfig(t *testing.T) config.Config {
	t.Helper()
	conf, err := config.New("../example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return conf
}

func loadPackagedConfig(t *testing.T) config.Config {
	t.Helper()
	data, err := ioutil.ReadFile("../deb/sphinx/etc/sphinx/sphinx.yaml")
	if err != nil {
		t.Fatal(err)
	}
	conf, err := config.LoadAndValidateYaml(data)
	if err != nil {
		t.Fatal(err)
	}
	// The packaged file selects redis. Matching and bucket names do not depend
	// on the storage backend; memory implements the same Add contract.
	conf.Storage = map[string]string{"type": "memory"}
	return conf
}

func (fx *proxyFixture) roundTrip(path, authorization string) *httptest.ResponseRecorder {
	fx.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://sphinx.example"+path, nil)
	req.Header.Set("Authorization", authorization)
	req.RemoteAddr = "192.0.2.1:1234"
	rec := httptest.NewRecorder()
	fx.daemon.ServeHTTP(rec, req)
	return rec
}

func basicAuthorization(scheme, user, pass string) string {
	token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return scheme + " " + token
}

// exerciseSharedBucket sends max requests that differ only by authentication
// scheme capitalization, then expects another of each capitalization to be
// rejected without being proxied. The credential bytes stay the same, so the
// requests have to consume one bucket. A different credential, and a
// different credential capitalization, must keep their own buckets.
func exerciseSharedBucket(t *testing.T, fx *proxyFixture, paths []string, limitName string, max uint, authorization func(scheme string) string, schemes []string, otherAuthorization, otherTokenCase string) {
	t.Helper()
	if max < 2 {
		t.Fatalf("limit %s max is %d, need at least 2", limitName, max)
	}
	for i := 0; i < int(max); i++ {
		scheme := schemes[i%len(schemes)]
		path := paths[i%len(paths)]
		auth := authorization(scheme)
		before := fx.upstream.count()
		rec := fx.roundTrip(path, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("limit %s request %d scheme %q path %s: status %d, want 200 while the shared bucket still has room",
				limitName, i, scheme, path, rec.Code)
		}
		if fx.upstream.count() != before+1 {
			t.Fatalf("limit %s request %d scheme %q was not proxied", limitName, i, scheme)
		}
		got := fx.upstream.last()
		if got.auth != auth {
			t.Fatalf("limit %s forwarded Authorization %q, want %q", limitName, got.auth, auth)
		}
		if strings.EqualFold(scheme, "basic") {
			if !got.basicOK || got.basicUser != "placeholder-user" {
				t.Fatalf("limit %s scheme %q was forwarded as %q but net/http BasicAuth rejected it (ok=%v user=%q)",
					limitName, scheme, got.auth, got.basicOK, got.basicUser)
			}
		}
		buckets := rec.Header().Values("X-Ratelimit-Bucket")
		if len(buckets) != 1 || buckets[0] != limitName {
			t.Fatalf("limit %s request %d scheme %q buckets %v, want [%s]", limitName, i, scheme, buckets, limitName)
		}
		remainings := rec.Header().Values("X-Ratelimit-Remaining")
		wantRemaining := strconv.Itoa(int(max) - i - 1)
		if len(remainings) != 1 || remainings[0] != wantRemaining {
			t.Fatalf("limit %s request %d scheme %q remaining %v, want [%s]; scheme capitalizations are not sharing one bucket",
				limitName, i, scheme, remainings, wantRemaining)
		}
	}

	for _, scheme := range schemes {
		for _, path := range paths {
			auth := authorization(scheme)
			before := fx.upstream.count()
			rec := fx.roundTrip(path, auth)
			if rec.Code != http.StatusTooManyRequests {
				forwarded := ""
				if fx.upstream.count() == before+1 {
					forwarded = fx.upstream.last().auth
				}
				t.Fatalf("limit %s scheme %q path %s status %d after %d shared requests, want 429 (proxied auth %q)",
					limitName, scheme, path, rec.Code, max, forwarded)
			}
			if fx.upstream.count() != before {
				t.Fatalf("limit %s scheme %q path %s was proxied after the bucket was full (auth %q)",
					limitName, scheme, path, fx.upstream.last().auth)
			}
			buckets := rec.Header().Values("X-Ratelimit-Bucket")
			if len(buckets) != 1 || buckets[0] != limitName {
				t.Fatalf("limit %s exhausted scheme %q buckets %v, want [%s]", limitName, scheme, buckets, limitName)
			}
			remainings := rec.Header().Values("X-Ratelimit-Remaining")
			if len(remainings) != 1 || remainings[0] != "0" {
				t.Fatalf("limit %s exhausted scheme %q remaining %v, want [0]", limitName, scheme, remainings)
			}
		}
	}

	rec := fx.roundTrip(paths[0], otherAuthorization)
	if rec.Code != http.StatusOK {
		t.Fatalf("limit %s different credential status %d, want 200 in its own bucket", limitName, rec.Code)
	}
	if got := rec.Header().Get("X-Ratelimit-Bucket"); got != limitName {
		t.Fatalf("limit %s different credential bucket %q", limitName, got)
	}
	if got := rec.Header().Get("X-Ratelimit-Remaining"); got != strconv.Itoa(int(max)-1) {
		t.Fatalf("limit %s different credential remaining %s, want %d", limitName, got, int(max)-1)
	}

	rec = fx.roundTrip(paths[0], otherTokenCase)
	if rec.Code != http.StatusOK {
		t.Fatalf("limit %s credential with a different capitalization status %d, want 200 in its own bucket", limitName, rec.Code)
	}
	if got := rec.Header().Get("X-Ratelimit-Remaining"); got != strconv.Itoa(int(max)-1) {
		t.Fatalf("limit %s credential capitalization remaining %s, want %d (only the scheme is case-insensitive)",
			limitName, got, int(max)-1)
	}
}

func TestExampleLimitsShareBucketAcrossAuthorizationSchemeCase(t *testing.T) {
	conf := loadExampleConfig(t)
	bearerCredential := "placeholder-credential"
	bearerAuth := func(scheme string) string {
		return scheme + " " + bearerCredential
	}
	basicAuth := func(scheme string) string {
		return basicAuthorization(scheme, "placeholder-user", "placeholder-pass")
	}
	encoded := strings.TrimPrefix(basicAuth("Basic"), "Basic ")

	t.Run("bearer-simple", func(t *testing.T) {
		exerciseSharedBucket(t, newProxyFixture(t, conf),
			[]string{"/resources/123"},
			"bearer-simple",
			conf.Limits["bearer-simple"].Max,
			bearerAuth,
			[]string{"Bearer", "bearer", "BEARER"},
			"Bearer placeholder-credential-other",
			"Bearer "+strings.ToUpper(bearerCredential),
		)
	})
	t.Run("basic-simple", func(t *testing.T) {
		exerciseSharedBucket(t, newProxyFixture(t, conf),
			[]string{"/resources/456"},
			"basic-simple",
			conf.Limits["basic-simple"].Max,
			basicAuth,
			[]string{"Basic", "basic", "BASIC"},
			basicAuthorization("Basic", "placeholder-user", "placeholder-pass-other"),
			"Basic "+strings.ToUpper(encoded),
		)
	})
	t.Run("bearer-special", func(t *testing.T) {
		exerciseSharedBucket(t, newProxyFixture(t, conf),
			[]string{"/special/resources/123"},
			"bearer-special",
			conf.Limits["bearer-special"].Max,
			bearerAuth,
			[]string{"Bearer", "bearer", "BEARER"},
			"Bearer placeholder-credential-other",
			"Bearer "+strings.ToUpper(bearerCredential),
		)
	})
	t.Run("basic-special", func(t *testing.T) {
		exerciseSharedBucket(t, newProxyFixture(t, conf),
			[]string{"/special/resources/456"},
			"basic-special",
			conf.Limits["basic-special"].Max,
			basicAuth,
			[]string{"Basic", "basic", "BASIC"},
			basicAuthorization("Basic", "placeholder-user", "placeholder-pass-other"),
			"Basic "+strings.ToUpper(encoded),
		)
	})
}

func TestPackagedLimitSharesBucketAcrossAuthorizationSchemeCase(t *testing.T) {
	conf := loadPackagedConfig(t)
	fx := newProxyFixture(t, conf)

	credential := "placeholder-credential"
	exerciseSharedBucket(t, fx,
		[]string{"/special/resources/item", "/resources/abc/special"},
		"sample-limit",
		conf.Limits["sample-limit"].Max,
		func(scheme string) string { return scheme + " " + credential },
		[]string{"Bearer", "bearer", "BEARER"},
		"Bearer placeholder-credential-other",
		"Bearer "+strings.ToUpper(credential),
	)
}
