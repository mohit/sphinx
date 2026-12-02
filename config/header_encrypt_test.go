package config

import (
	"strings"
	"testing"
)

// Header limit keys become rate-limit bucket names. An empty encrypt salt
// leaves the header value intact, so a credential header is stored in the
// clear. Validation must reject that configuration. A non-empty encrypt value,
// and limits that do not key on headers, stay valid.

func TestEmptyEncryptOnCredentialHeaderIsRejected(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "authorization header with encrypt omitted",
			body: headerLimitYAML("Authorization", false, ""),
		},
		{
			name: "authorization header with empty encrypt",
			body: headerLimitYAML("Authorization", true, ""),
		},
		{
			name: "api key header with encrypt omitted",
			body: headerLimitYAML("X-Api-Key", false, ""),
		},
		{
			name: "api key header with empty encrypt",
			body: headerLimitYAML("X-Api-Key", true, ""),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadAndValidateYaml([]byte(tc.body))
			if err == nil {
				t.Fatal("configuration keys a header with an empty encrypt salt and was accepted")
			}
		})
	}
}

func TestNonEmptyEncryptOnHeaderKeyIsAccepted(t *testing.T) {
	_, err := LoadAndValidateYaml([]byte(headerLimitYAML("Authorization", true, "PLACEHOLDER_SALT")))
	if err != nil {
		t.Fatal(err)
	}
}

func TestLimitsThatDoNotKeyOnHeadersStayValid(t *testing.T) {
	body := `
proxy:
  handler: http
  host: http://proxy.example.com
  listen: :8080
storage:
  type: memory
limits:
  everyone:
    interval: 15
    max: 5
    keys:
      ip: ""
      global: ""
`
	if _, err := LoadAndValidateYaml([]byte(body)); err != nil {
		t.Fatal(err)
	}
}

func headerLimitYAML(header string, includeEncrypt bool, encrypt string) string {
	var b strings.Builder
	b.WriteString(`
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
`)
	if includeEncrypt {
		b.WriteString("        encrypt: \"")
		b.WriteString(encrypt)
		b.WriteString("\"\n")
	}
	b.WriteString("        names:\n          - \"")
	b.WriteString(header)
	b.WriteString("\"\n")
	return b.String()
}
