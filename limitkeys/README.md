# limitkeys
--
    import "github.com/Clever/sphinx/limitkeys"


## Usage

#### func  NewHeaderLimitKeys

```go
func NewHeaderLimitKeys(config interface{}) ([]LimitKey, error)
```
NewHeaderLimitKeys creates a slice of headerLimitKeys that keys on the named
request header

#### func  NewIPLimitKeys

```go
func NewIPLimitKeys(config interface{}) ([]LimitKey, error)
```
NewIPLimitKeys creates a slice of ipLimitKeys that returns a key based on
request remoteaddr

#### func  NewGlobalLimitKey

```go
func NewGlobalLimitKey(config interface{}) ([]LimitKey, error)
```
NewGlobalLimitKey creates a slice of globalLimitKey that always returns the same key

#### type EmptyKeyError

```go
type EmptyKeyError struct {
}
```

A EmptyKeyError signifies that the request does not contain enough information
to create a key.

#### func (EmptyKeyError) Error

```go
func (eke EmptyKeyError) Error() string
```

#### type InvalidKeyError

```go
type InvalidKeyError struct {
}
```

An InvalidKeyError signifies that the request carries the information for a key
in a form that does not identify one caller, so the request must be refused.

#### func (InvalidKeyError) Error

```go
func (ike InvalidKeyError) Error() string
```

#### type LimitKey

```go
type LimitKey interface {
	Type() string
	Key(common.Request) (string, error)
}
```

A LimitKey returns a string key based on the request for creating bucketnames.
