package limit

import (
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Clever/leakybucket"
	"github.com/Clever/sphinx/common"
	"github.com/Clever/sphinx/config"
)

// recordingStorage is the leakybucket.Storage boundary shared by the memory,
// Redis, and DynamoDB backends. Those backends persist the Create name as the
// bucket key. This recorder keeps that name and does not transform it.
type recordingStorage struct {
	names []string
}

type recordingBucket struct{}

func (recordingBucket) Capacity() uint   { return 1 }
func (recordingBucket) Remaining() uint  { return 1 }
func (recordingBucket) Reset() time.Time { return time.Now().Add(time.Minute) }
func (recordingBucket) Add(uint) (leakybucket.BucketState, error) {
	return leakybucket.BucketState{Capacity: 1, Remaining: 1, Reset: time.Now().Add(time.Minute)}, nil
}

func (s *recordingStorage) Create(name string, capacity uint, rate time.Duration) (leakybucket.Bucket, error) {
	s.names = append(s.names, name)
	return recordingBucket{}, nil
}

func TestHeaderBucketNameHidesRawHeaderValue(t *testing.T) {
	t.Run("shipped example limits", func(t *testing.T) {
		data := mustRead(t, "../example.yaml")
		cfg, err := config.LoadYaml(data)
		if err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			limit string
			path  string
			value string
		}{
			{"basic-simple", "/generic/resources/item", "Basic PLACEHOLDER_BASIC"},
			{"basic-special", "/special/resources/item", "Basic PLACEHOLDER_BASIC_SPECIAL"},
			{"bearer-simple", "/generic/resources/item", "bearer PLACEHOLDER_BEARER"},
		}
		for _, tc := range cases {
			t.Run(tc.limit, func(t *testing.T) {
				store := &recordingStorage{}
				lim, err := New(tc.limit, cfg.Limits[tc.limit], store)
				if err != nil {
					t.Fatal(err)
				}
				req := sphinxRequest(tc.path, func(h http.Header) {
					h.Set("Authorization", tc.value)
				})
				if _, err := lim.Add(req); err != nil {
					t.Fatal(err)
				}
				assertNoRawHeader(t, store.names, "PLACEHOLDER_BASIC", "PLACEHOLDER_BASIC_SPECIAL", "PLACEHOLDER_BEARER", tc.value)
			})
		}
	})

	t.Run("empty encrypt still hides every header component", func(t *testing.T) {
		for _, body := range []string{customHeaderYAML(false), customHeaderYAML(true)} {
			cfg, err := config.LoadYaml([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			store := &recordingStorage{}
			lim, err := New("clients", cfg.Limits["clients"], store)
			if err != nil {
				t.Fatal(err)
			}
			first := sphinxRequest("/v1/items", func(h http.Header) {
				h.Set("Authorization", "PLACEHOLDER_AUTHORIZATION")
				h.Add("X-Api-Key", "PLACEHOLDER_MULTI_A")
				h.Add("X-Api-Key", "PLACEHOLDER_MULTI_B")
			})
			if _, err := lim.Add(first); err != nil {
				t.Fatal(err)
			}
			if _, err := lim.Add(first); err != nil {
				t.Fatal(err)
			}
			assertNoRawHeader(t, store.names,
				"PLACEHOLDER_AUTHORIZATION", "PLACEHOLDER_MULTI_A", "PLACEHOLDER_MULTI_B")
			if len(uniqueNames(store.names)) != 1 {
				t.Fatalf("the same headers produced %d bucket names, want 1", len(uniqueNames(store.names)))
			}

			otherStore := &recordingStorage{}
			other, err := New("clients", cfg.Limits["clients"], otherStore)
			if err != nil {
				t.Fatal(err)
			}
			second := sphinxRequest("/v1/items", func(h http.Header) {
				h.Set("Authorization", "PLACEHOLDER_AUTHORIZATION_OTHER")
				h.Add("X-Api-Key", "PLACEHOLDER_MULTI_A")
				h.Add("X-Api-Key", "PLACEHOLDER_MULTI_B")
			})
			if _, err := other.Add(second); err != nil {
				t.Fatal(err)
			}
			assertNoRawHeader(t, otherStore.names, "PLACEHOLDER_AUTHORIZATION_OTHER")
			if store.names[0] == otherStore.names[0] {
				t.Fatal("different header values share one bucket name")
			}
		}
	})
}

func assertNoRawHeader(t *testing.T, names []string, raw ...string) {
	t.Helper()
	if len(names) == 0 {
		t.Fatal("rate limit storage was not asked to create a bucket")
	}
	for _, name := range names {
		for _, secret := range raw {
			if secret != "" && strings.Contains(name, secret) {
				t.Fatalf("bucket name contains the raw header value %q", secret)
			}
		}
	}
}

func uniqueNames(names []string) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for _, name := range names {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

func sphinxRequest(path string, set func(http.Header)) common.Request {
	req := httptest.NewRequest(http.MethodGet, "http://upstream.example"+path, nil)
	set(req.Header)
	req.RemoteAddr = "203.0.113.10:4242"
	return common.HTTPToSphinxRequest(req)
}

func customHeaderYAML(explicitEmpty bool) string {
	encrypt := ""
	if explicitEmpty {
		encrypt = "        encrypt: \"\"\n"
	}
	return `
proxy:
  handler: http
  host: http://proxy.example.com
  listen: :8080
storage:
  type: memory
limits:
  clients:
    interval: 15
    max: 5
    keys:
      headers:
` + encrypt + `        names:
          - "Authorization"
          - "X-Api-Key"
      ip: ""
`
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := ioutil.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
