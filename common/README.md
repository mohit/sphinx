# common
--
    import "github.com/Clever/sphinx/common"


## Usage

```go
var ErrAmbiguousCredentials = errors.New("credentials have more than one token")
```
ErrAmbiguousCredentials is returned for credentials that upstream parsers could
read as different values.

#### func  CanonicalHeaderValue

```go
func CanonicalHeaderValue(name, value string) (string, error)
```
CanonicalHeaderValue returns the form of a single header field value that
identifies a caller. White space is trimmed, and for credentials headers the
auth-scheme is case-folded and separated from the credentials by one space.

#### func  FoldScheme

```go
func FoldScheme(scheme string) string
```
FoldScheme returns the case-insensitive form of an auth-scheme.

#### func  HeaderFields

```go
func HeaderFields(value string) []string
```
HeaderFields splits a header value around runs of white space.

#### func  IsCredentialsHeader

```go
func IsCredentialsHeader(name string) bool
```
IsCredentialsHeader reports whether the named header carries `auth-scheme [ 1*SP
( token68 / #auth-param ) ]` credentials (RFC 7235).

#### func  TrimHeaderSpace

```go
func TrimHeaderSpace(value string) string
```
TrimHeaderSpace removes leading and trailing white space from a header value.

#### func  ConstructMockRequestWithHeaders

```go
func ConstructMockRequestWithHeaders(headers map[string][]string) *http.Request
```
ConstructMockRequestWithHeaders constructs an http.Request with the given
headers

#### func  Hash

```go
func Hash(str, salt string) string
```
Hash hashes a string based on the given salt

#### func  InSlice

```go
func InSlice(a string, list []string) bool
```
InSlice tests whether or not a string exists in a slice of strings

#### func  ReMarshal

```go
func ReMarshal(config interface{}, target interface{}) error
```
ReMarshal parses interface{} into concrete types

#### func  SortedKeys

```go
func SortedKeys(obj map[string]interface{}) []string
```
SortedKeys returns a sorted slice of map keys

#### type Request

```go
type Request map[string]interface{}
```

Request contains any info necessary to ratelimit a request

#### func  HTTPToSphinxRequest

```go
func HTTPToSphinxRequest(r *http.Request) Request
```
HTTPToSphinxRequest converts an http.Request to a Request
