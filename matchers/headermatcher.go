package matchers

import (
	"net/http"
	"regexp"
	"regexp/syntax"
	"strings"

	"github.com/Clever/sphinx/common"
)

// type to deserialize configuration
type matcherConfig struct {
	MatchAny []matcherItem `yaml:"match_any"`
}

type matcherItem struct {
	Name  string
	Match string
}

type headerMatcher struct {
	headers []headerMatch
}

type headerMatch struct {
	Name          string
	Match         *regexp.Regexp
	authorization bool
	// literals are the case-sensitive literal strings in Match, used to find
	// how the regexp spells an auth-scheme.
	literals []string
}

func newHeaderMatch(name string, value string) (headerMatch, error) {

	matcher := headerMatch{Name: name, authorization: common.IsAuthorizationHeader(name)}
	if value == "" {
		return matcher, nil
	}

	match, err := regexp.Compile(value)
	if err != nil {
		return matcher, err
	}
	matcher.Match = match
	if matcher.authorization {
		parsed, err := syntax.Parse(value, syntax.Perl)
		if err != nil {
			return matcher, err
		}
		matcher.literals = regexpLiterals(parsed, nil)
	}
	return matcher, nil
}

func regexpLiterals(re *syntax.Regexp, literals []string) []string {
	if re.Op == syntax.OpLiteral && re.Flags&syntax.FoldCase == 0 {
		literals = append(literals, string(re.Rune))
	}
	for _, sub := range re.Sub {
		literals = regexpLiterals(sub, literals)
	}
	return literals
}

// matches reports whether value passes the regexp. For Authorization headers
// the auth-scheme is case-insensitive, so the value also matches when the
// regexp accepts it with the scheme spelled another way.
func (hm headerMatch) matches(value string) bool {
	if hm.Match.MatchString(value) {
		return true
	}
	if !hm.authorization {
		return false
	}
	scheme, credentials, ok := common.SplitAuthorization(value)
	if !ok {
		return false
	}
	for _, spelling := range hm.schemeSpellings(scheme) {
		if hm.Match.MatchString(common.JoinAuthorization(spelling, credentials)) {
			return true
		}
	}
	return false
}

// schemeSpellings lists capitalizations of scheme to try against the regexp:
// lower, upper and canonical case, plus every spelling of the scheme that
// appears in a literal of the regexp (e.g. "OAuth" or "DPoP").
func (hm headerMatch) schemeSpellings(scheme string) []string {
	spellings := []string{
		strings.ToLower(scheme),
		strings.ToUpper(scheme),
		common.CanonicalAuthScheme(scheme),
	}
	for _, literal := range hm.literals {
		for i := 0; i+len(scheme) <= len(literal); i++ {
			if candidate := literal[i : i+len(scheme)]; asciiEqualFold(candidate, scheme) {
				spellings = append(spellings, candidate)
			}
		}
	}
	return spellings
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if asciiLower(a[i]) != asciiLower(b[i]) {
			return false
		}
	}
	return true
}

func asciiLower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func (hm headerMatcher) Match(request common.Request) bool {

	// should have an header with hm.Name
	if _, ok := request["headers"]; !ok {
		return false
	}
	headers := request["headers"].(http.Header)
	for _, matcher := range hm.headers {
		header, ok := headers[http.CanonicalHeaderKey(matcher.Name)]
		// ignore if header is not found
		if !ok {
			continue
		}
		// call it a match when header is found and there is no regexp
		if matcher.Match == nil {
			return true
		}
		// consider it a match when any of the header values pass the regexp
		for _, headerval := range header {
			if matcher.matches(headerval) {
				return true
			}
		}
	}
	return false
}

type headerMatcherFactory struct{}

func (hmf headerMatcherFactory) Type() string {
	return "headers"
}

func (hmf headerMatcherFactory) Create(config interface{}) (Matcher, error) {
	headermatcherconfig := matcherConfig{}
	if err := common.ReMarshal(config, &headermatcherconfig); err != nil {
		return headerMatcher{}, err
	}

	if len(headermatcherconfig.MatchAny) == 0 {
		return headerMatcher{}, errorMatcherConfig{
			name:    hmf.Type(),
			message: "missing key match_any",
		}
	}

	headers := []headerMatch{}
	for _, headerdetails := range headermatcherconfig.MatchAny {
		if headerdetails.Name == "" {
			return headerMatcher{}, errorMatcherConfig{
				name:    hmf.Type(),
				message: "name required for headers",
			}
		}

		headermatch, err := newHeaderMatch(headerdetails.Name, headerdetails.Match)
		if err != nil {
			return headerMatcher{}, err
		}
		headers = append(headers, headermatch)
	}
	return headerMatcher{headers: headers}, nil
}
