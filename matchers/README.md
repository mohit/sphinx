# matchers
--
    import "github.com/Clever/sphinx/matchers"


## Usage

#### type Matcher

```go
type Matcher interface {
	Match(common.Request) bool
}
```

A Matcher determines if a common.Request matches its requirements.

#### type MatcherFactory

```go
type MatcherFactory interface {
	Type() string
	Create(config interface{}) (Matcher, error)
}
```

A MatcherFactory creates a Matcher based on a config.

#### func  Excludes

```go
func Excludes(matcher Matcher, request common.Request) bool
```
Excludes reports whether matcher, used as an exclude, removes request from a
limit. Matchers that only exclude a request when nothing in it escapes the match
implement Exclude; for the rest it is the same as Match.

#### func  MatcherFactoryFinder

```go
func MatcherFactoryFinder(name string) MatcherFactory
```
MatcherFactoryFinder finds a MatcherFactory by name.
