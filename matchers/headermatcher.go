package matchers

import (
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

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
	Name  string
	Match *regexp.Regexp
}

func newHeaderMatch(name string, value string) (headerMatch, error) {

	matcher := headerMatch{Name: name}
	if value == "" {
		return matcher, nil
	}

	match, err := regexp.Compile(value)
	matcher.Match = match
	return matcher, err
}

// schemeSpellings returns the spellings of scheme, which an upstream treats
// case-insensitively, that a pattern written against it may use.
func schemeSpellings(pattern, scheme string) []string {
	folded := common.FoldScheme(scheme)
	spellings := []string{scheme, folded, strings.ToUpper(folded)}
	if _, size := utf8.DecodeRuneInString(folded); size > 0 {
		spellings = append(spellings, strings.ToUpper(folded[:size])+folded[size:])
	}
	n := utf8.RuneCountInString(scheme)
	for i := range pattern {
		j := i
		for k := 0; k < n && j < len(pattern); k++ {
			_, size := utf8.DecodeRuneInString(pattern[j:])
			j += size
		}
		if strings.EqualFold(pattern[i:j], scheme) {
			spellings = append(spellings, pattern[i:j])
		}
	}
	return spellings
}

func (m headerMatch) matchValue(value string) bool {
	if m.Match.MatchString(value) {
		return true
	}
	if !common.IsCredentialsHeader(m.Name) {
		return false
	}
	fields := common.HeaderFields(value)
	if len(fields) < 2 {
		return false
	}
	credentials := strings.Join(fields[1:], " ")
	for _, scheme := range schemeSpellings(m.Match.String(), fields[0]) {
		if m.Match.MatchString(scheme + " " + credentials) {
			return true
		}
	}
	return false
}

func (hm headerMatcher) evaluate(request common.Request, all bool) bool {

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
		matched := 0
		for _, headerval := range header {
			if matcher.matchValue(headerval) {
				matched++
			}
		}
		if matched > 0 && (!all || matched == len(header)) {
			return true
		}
	}
	return false
}

// Match is true when any value of a configured header passes its regexp.
func (hm headerMatcher) Match(request common.Request) bool {
	return hm.evaluate(request, false)
}

// Exclude is true only when every value of a configured header passes its
// regexp, so adding a field to a request cannot remove it from a limit.
func (hm headerMatcher) Exclude(request common.Request) bool {
	return hm.evaluate(request, true)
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
