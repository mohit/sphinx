package limitkeys

import (
	"testing"
)

func TestIPLimitKey(t *testing.T) {
	limitkey := ipLimitKey{}

	request := map[string]interface{}{
		"remoteaddr": "127.0.0.1",
	}
	if key, err := limitkey.Key(request); err != nil || key != "ip:127.0.0.1" {
		t.Error("IPLimitKey did not match")
	}

}

// connections from one address share a key whatever their source port
func TestIPLimitKeyIgnoresPort(t *testing.T) {
	limitkey := ipLimitKey{}

	for remoteaddr, want := range map[string]string{
		"127.0.0.1:53306":  "ip:127.0.0.1",
		"127.0.0.1:43446":  "ip:127.0.0.1",
		"[::1]:53306":      "ip:::1",
		"[2001:db8::1]:80": "ip:2001:db8::1",
		"::1":              "ip:::1",
	} {
		key, err := limitkey.Key(map[string]interface{}{"remoteaddr": remoteaddr})
		if err != nil || key != want {
			t.Errorf("IPLimitKey for %q: got %q, %v; want %q", remoteaddr, key, err, want)
		}
	}
}

// returns correct error when remoteaddr is not set
func TestIPLimitKeyNoRemoteAddr(t *testing.T) {
	limitkey := ipLimitKey{}

	request := map[string]interface{}{
		"headers": "boo",
	}
	key, err := limitkey.Key(request)
	if key != "" {
		t.Errorf("Expecting empty key when remoteaddr is not found, but got: %s", key)
	}
	if emptyKeyError, ok := err.(EmptyKeyError); !ok ||
		emptyKeyError.Error() != "LimitKeyType: ip. No remoteaddr key in request" {
		t.Error("Failed to return correct error when ip is not found")
	}
}
