package matchers

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/Clever/sphinx/common"
	"gopkg.in/yaml.v1"
)

type TestHeaderConfig struct {
	Headers interface{}
}

func getHeaderMatcher(config []byte) (Matcher, error) {

	headerConfig := TestHeaderConfig{}
	yaml.Unmarshal(config, &headerConfig)

	factory := headerMatcherFactory{}
	return factory.Create(headerConfig.Headers)
}

func getRequest(headers map[string][]string) common.Request {
	httprequest := common.ConstructMockRequestWithHeaders(headers)
	return common.HTTPToSphinxRequest(httprequest)
}

func TestHeaderMatcherFactory(t *testing.T) {
	config := []byte(`
headers:
  match_any:
    - name: "Authorization"
      match: "Bearer.*"
    - name: "X-Forwarded-For"
`)
	headermatcher, err := getHeaderMatcher(config)
	if err != nil {
		t.Fatalf("Failed to create HeaderMatcher: %s", err)
	}

	if len(headermatcher.(headerMatcher).headers) != 2 {
		t.Fatalf("Expected two Headers in HeaderMatcher found: %d",
			len(headermatcher.(headerMatcher).headers))
	}
	for _, header := range headermatcher.(headerMatcher).headers {
		if header.Name == "X-Forwarded-For" {
			if header.Match != nil {
				t.Fatalf("Expected X-Forwarded-For match to be nil. Found:%s",
					header.Match.String())
			}
		} else if header.Match == nil {
			t.Fatalf("Expected Authorization header to have a match")
		}
	}
}

func TestHeaderMatcherFactoryBadData(t *testing.T) {
	config := []byte(`
headers:
  match_any:
    - "Authorization": "Bearer.*"
    - name: "X-Forwarded-For"
`)
	headerConfig := TestHeaderConfig{}
	yaml.Unmarshal(config, &headerConfig)

	factory := headerMatcherFactory{}
	if _, err := factory.Create(headerConfig.Headers); err == nil {
		t.Error("Expected error when headers have no name")
	}

	config = []byte(`
headers:
  - "Authorization": "Bearer.*"
  - name: "X-Forwarded-For"
`)
	yaml.Unmarshal(config, &headerConfig)
	if _, err := factory.Create(headerConfig.Headers); err == nil {
		t.Error("expected error when match_any is missing")
	}
}

func TestRegexMatches(t *testing.T) {
	config := []byte(`
headers:
  match_any:
    - name: "Authorization"
      match: "Bearer.*"
    - name: "X-Forwarded-For"
      match: "192.0.0.1"
`)
	headermatcher, err := getHeaderMatcher(config)
	if err != nil {
		t.Fatalf("Failed to create HeaderMatcher: %s", err)
	}
	request := getRequest(map[string][]string{
		"Authorization": []string{"Bearer 12345"},
	})

	if !headermatcher.Match(request) {
		t.Fatalf("Should have matched Header Authorization")
	}

	request = getRequest(map[string][]string{
		"Authorization": []string{"Basic 12345"},
	})
	if headermatcher.Match(request) {
		t.Fatalf("Should NOT have matched Header Authorization Basic")
	}

	request = getRequest(map[string][]string{
		"X-Forwarded-For": []string{"192.0.0.1", "127.0.0.1"},
		"Authorization":   []string{"Basic 12345"},
	})
	if !headermatcher.Match(request) {
		t.Fatalf("Should have matched X-Forwarded-For")
	}
	request = getRequest(map[string][]string{
		"Authorization": []string{"Basic 12345"},
	})
	if headermatcher.Match(request) {
		t.Fatalf("Should NOT have matched Header Authorization Basic")
	}
}

func TestAuthSchemeCaseAndSpacing(t *testing.T) {
	for _, pattern := range []string{"Bearer.*", "^Bearer [^ ]+$", "bearer", "^BEARER", "Basic.*|Bearer.*"} {
		headermatcher, err := getHeaderMatcher([]byte(fmt.Sprintf(`
headers:
  match_any:
    - name: "Authorization"
      match: %q
`, pattern)))
		if err != nil {
			t.Fatalf("Failed to create HeaderMatcher: %s", err)
		}
		for _, value := range []string{"Bearer 12345", "bearer 12345", "BEARER 12345", "bEaReR\t 12345", "Bearer\u00a012345"} {
			if !headermatcher.Match(getRequest(map[string][]string{"Authorization": []string{value}})) {
				t.Errorf("pattern %q should match %q", pattern, value)
			}
		}
		if headermatcher.Match(getRequest(map[string][]string{"Authorization": []string{"Token 12345"}})) {
			t.Errorf("pattern %q should not match another scheme", pattern)
		}
	}

	// other headers are matched as sent
	headermatcher, err := getHeaderMatcher([]byte(`
headers:
  match_any:
    - name: "X-Client"
      match: "^Bearer"
`))
	if err != nil {
		t.Fatalf("Failed to create HeaderMatcher: %s", err)
	}
	if headermatcher.Match(getRequest(map[string][]string{"X-Client": []string{"bearer 12345"}})) {
		t.Error("non-credentials header should be matched case-sensitively")
	}
}

func TestExcludeNeedsEveryValue(t *testing.T) {
	headermatcher, err := getHeaderMatcher([]byte(`
headers:
  match_any:
    - name: "Authorization"
      match: "^Basic "
`))
	if err != nil {
		t.Fatalf("Failed to create HeaderMatcher: %s", err)
	}

	single := getRequest(map[string][]string{"Authorization": []string{"basic 12345"}})
	if !Excludes(headermatcher, single) {
		t.Error("single matching value should be excluded")
	}
	repeated := getRequest(map[string][]string{"Authorization": []string{"Bearer 12345", "Basic 12345"}})
	if !headermatcher.Match(repeated) {
		t.Error("Match should be true when any value matches")
	}
	if Excludes(headermatcher, repeated) {
		t.Error("request with a value outside the exclude should not be excluded")
	}
	both := getRequest(map[string][]string{"Authorization": []string{"Basic 12345", "Basic 67890"}})
	if !Excludes(headermatcher, both) {
		t.Error("request whose values all match should be excluded")
	}
}

func TestHeaderPresence(t *testing.T) {
	config := []byte(`
headers:
  match_any:
    - name: "Authorization"
`)
	headermatcher, err := getHeaderMatcher(config)
	if err != nil {
		t.Fatalf("Failed to create HeaderMatcher: %s", err)
	}

	request := getRequest(map[string][]string{
		"Authorization": []string{"Bearer 12345"},
	})
	if !headermatcher.Match(request) {
		t.Fatalf("Should have matched Header Authorization")
	}

	request = getRequest(map[string][]string{
		"X-Forwarded-For": []string{"192.0.0.1"},
	})
	if headermatcher.Match(request) {
		t.Fatalf("Should NOT have matched Header X-Forwarded-For")
	}
}

// Benchmarks HeaderMatcher.Match with a config with numHeaders headers and
// requests with numHeaders headers, where none of the headers match.
var benchHeader = func(b *testing.B, numHeaders int) {
	config := "headers:\n  match_any:\n"
	headers := map[string][]string{}
	for i := 0; i < numHeaders; i++ {
		str := strconv.Itoa(i)
		config += fmt.Sprintf("    - name: \"%s\"\n      match: \"%s\"\n", str, str)
		strPlus := strconv.Itoa(i + 1)
		headers[str] = []string{strPlus}
	}
	headerMatcher, err := getHeaderMatcher([]byte(config))
	if err != nil {
		b.Fatal(err)
	}
	request := getRequest(headers)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		headerMatcher.Match(request)
	}
}

func Benchmark1Header(b *testing.B) {
	benchHeader(b, 1)
}

func Benchmark100Headers(b *testing.B) {
	benchHeader(b, 100)
}
