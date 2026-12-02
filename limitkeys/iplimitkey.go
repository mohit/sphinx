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

	return "ip:" + peerIP(request["remoteaddr"].(string)), nil
}

// peerIP drops the source port from a host:port remote address, since each
// new client connection uses a different port.
func peerIP(remoteaddr string) string {
	host, _, err := net.SplitHostPort(remoteaddr)
	if err != nil {
		return remoteaddr
	}
	return host
}

// NewIPLimitKeys creates a slice of ipLimitKeys that returns a key based on the
// peer IP address of the request's connection
func NewIPLimitKeys(config interface{}) ([]LimitKey, error) {
	return []LimitKey{ipLimitKey{}}, nil
}
