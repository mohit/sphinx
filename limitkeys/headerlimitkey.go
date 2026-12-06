package limitkeys

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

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

	// net/http stores incoming header names in canonical form
	name := http.CanonicalHeaderKey(hlk.name)
	values, ok := headers[name]
	if !ok {
		return "", EmptyKeyError{hlk,
			fmt.Sprintf("Header %s not found in request", name)}
	}

	return fmt.Sprintf("%s:%s", name,
		common.Hash(strings.Join(values, ";"), hlk.salt)), nil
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
	names := make([]string, len(conf.Names))
	for i, header := range conf.Names {
		names[i] = http.CanonicalHeaderKey(header)
	}
	keys := []LimitKey{}
	sort.Strings(names) // order of config should not change bucketnames
	for _, header := range names {
		keys = append(keys, &headerLimitKey{name: header, salt: conf.Encrypt})
	}
	return keys, nil
}
