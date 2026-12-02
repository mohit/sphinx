package limitkeys

import (
	"fmt"
	"net/http"
	"sort"

	"github.com/Clever/sphinx/common"
)

type headerLimitKey struct {
	name string
	salt string
}

func (hlk headerLimitKey) Type() string {
	return "header"
}

func (hlk headerLimitKey) Key(request common.Request) (string, error) {

	if _, ok := request["headers"]; !ok {
		return "", EmptyKeyError{hlk, "No headers in request"}
	}

	headers := request["headers"].(http.Header)

	values, ok := headers[hlk.name]
	if !ok {
		return "", EmptyKeyError{hlk,
			fmt.Sprintf("Header %s not found in request", hlk.name)}
	}
	// Upstreams differ in which of several fields they read, so a repeated
	// header cannot be reduced to one caller.
	if len(values) > 1 {
		return "", InvalidKeyError{hlk,
			fmt.Sprintf("Header %s is repeated in request", hlk.name)}
	}
	value := ""
	if len(values) == 1 {
		value = values[0]
	}

	canonical, err := common.CanonicalHeaderValue(hlk.name, value)
	if err != nil {
		return "", InvalidKeyError{hlk, fmt.Sprintf("Header %s: %s", hlk.name, err)}
	}
	return fmt.Sprintf("%s:%s", hlk.name, common.Hash(canonical, hlk.salt)), nil
}

type headerConfig struct {
	Names   []string
	Encrypt string
}

// NewHeaderLimitKeys creates a slice of headerLimitKeys that keys on the named request header
func NewHeaderLimitKeys(config interface{}) ([]LimitKey, error) {
	conf := headerConfig{}
	err := common.ReMarshal(config, &conf)
	if err != nil {
		return nil, err
	}
	keys := []LimitKey{}
	sort.Strings(conf.Names) // order of config should not change bucketnames
	for _, header := range conf.Names {
		keys = append(keys, &headerLimitKey{name: header, salt: conf.Encrypt})
	}
	return keys, nil
}
