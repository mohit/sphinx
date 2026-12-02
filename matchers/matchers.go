package matchers

import (
	"fmt"

	"github.com/Clever/sphinx/common"
)

var (
	matcherFactories = [...]MatcherFactory{
		pathMatcherFactory{},
		headerMatcherFactory{},
	}
)

// MatcherFactoryFinder finds a MatcherFactory by name.
func MatcherFactoryFinder(name string) MatcherFactory {
	for _, factory := range matcherFactories {
		if factory.Type() == name {
			return factory
		}
	}
	return nil
}

type errorMatcherConfig struct {
	name    string
	message string
}

func (emc errorMatcherConfig) Error() string {
	return fmt.Sprintf("InvalidMatcherConfig: %s - %s",
		emc.name, emc.message)
}

// A Matcher determines if a common.Request matches its requirements.
type Matcher interface {
	Match(common.Request) bool
}

type excluder interface {
	Exclude(common.Request) bool
}

// Excludes reports whether matcher, used as an exclude, removes request from a limit.
// Matchers that only exclude a request when nothing in it escapes the match
// implement Exclude; for the rest it is the same as Match.
func Excludes(matcher Matcher, request common.Request) bool {
	if e, ok := matcher.(excluder); ok {
		return e.Exclude(request)
	}
	return matcher.Match(request)
}

// A MatcherFactory creates a Matcher based on a config.
type MatcherFactory interface {
	Type() string
	Create(config interface{}) (Matcher, error)
}
