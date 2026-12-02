package limitkeys

import (
	"net"

	"github.com/Clever/sphinx/common"
)

type ipLimitKey struct{}

func (ilk ipLimitKey) Type() string {
	return "ip"
}

func (ilk ipLimitKey) Key(request common.Request) (string, error) {

	if _, ok := request["remoteaddr"]; !ok {
		return "", EmptyKeyError{ilk, "No remoteaddr key in request"}
	}

	// http.Request.RemoteAddr is host:port, and every connection has its own port.
	addr := request["remoteaddr"].(string)
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	return "ip:" + addr, nil
}

// NewIPLimitKeys creates a slice of ipLimitKeys that returns a key based on request remoteaddr
func NewIPLimitKeys(config interface{}) ([]LimitKey, error) {
	return []LimitKey{ipLimitKey{}}, nil
}
