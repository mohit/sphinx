package limitkeys

import (
	"testing"

	"github.com/Clever/sphinx/common"
)

func getRequest(headers map[string][]string) common.Request {
	httprequest := common.ConstructMockRequestWithHeaders(headers)
	return common.HTTPToSphinxRequest(httprequest)
}

func TestKeysWithHeaders(t *testing.T) {
	limitkey := headerLimitKey{
		name: "Authorization",
	}

	request := getRequest(map[string][]string{
		"Authorization": []string{"Bearer 12345"},
	})
	if key, err := limitkey.Key(request); err != nil || key != "Authorization:bearer 12345" {
		t.Errorf("HeaderKey did not match: %q, %v", key, err)
	}

	limitkey = headerLimitKey{
		name: "X-Forwarded-For",
	}

	request = getRequest(map[string][]string{
		"X-Forwarded-For": []string{" 127.0.0.1 "},
	})
	if key, err := limitkey.Key(request); err != nil || key != "X-Forwarded-For:127.0.0.1" {
		t.Errorf("Header key for X-Forwarded-For did not match: %q, %v", key, err)
	}
}

func TestKeysWithHeadersSalt(t *testing.T) {
	limitkey := headerLimitKey{
		name: "Authorization",
		salt: "the_salt",
	}

	request := getRequest(map[string][]string{
		"Authorization": []string{"Bearer 12345"},
	})
	key, err := limitkey.Key(request)
	if err != nil {
		t.Fatal(err)
	} else if key == "Authorization:bearer 12345" || key == "Authorization:Bearer 12345" {
		t.Error("HeaderKey not encrypted")
	}

	request = getRequest(map[string][]string{
		"Authorization": []string{"BEARER\t 12345"},
	})
	if variant, err := limitkey.Key(request); err != nil || variant != key {
		t.Errorf("salted key for scheme case and spacing variant differs: %q, %v", variant, err)
	}
}

func TestKeysWithCanonicalAuthorization(t *testing.T) {
	limitkey := headerLimitKey{name: "Authorization"}

	for _, value := range []string{
		"Bearer 12345",
		"bearer 12345",
		"BEARER 12345",
		"Bearer  12345",
		"Bearer\t12345",
		" Bearer 12345 ",
		"Bearer\u00a012345",
		"Bearer\xa012345",
		"Bearer 12345\xa0",
		"Bearer\u200312345",
	} {
		request := getRequest(map[string][]string{"Authorization": []string{value}})
		if key, err := limitkey.Key(request); err != nil || key != "Authorization:bearer 12345" {
			t.Errorf("value %q: key %q, err %v", value, key, err)
		}
	}

	// tokens are case-sensitive, only the scheme is folded
	request := getRequest(map[string][]string{"Authorization": []string{"Bearer ABCDE"}})
	if key, err := limitkey.Key(request); err != nil || key != "Authorization:bearer ABCDE" {
		t.Errorf("key %q, err %v", key, err)
	}
}

func TestKeysWithRepeatedHeader(t *testing.T) {
	for _, name := range []string{"Authorization", "X-Forwarded-For"} {
		limitkey := headerLimitKey{name: name, salt: "the_salt"}
		request := getRequest(map[string][]string{
			name: []string{"Bearer 12345", "variant"},
		})
		key, err := limitkey.Key(request)
		if key != "" {
			t.Errorf("%s: expected no key for repeated header, got %q", name, key)
		}
		if _, ok := err.(InvalidKeyError); !ok {
			t.Errorf("%s: expected InvalidKeyError for repeated header, got %v", name, err)
		}
	}
}

func TestKeysWithAmbiguousCredentials(t *testing.T) {
	limitkey := headerLimitKey{name: "Authorization"}
	for _, value := range []string{
		"Bearer 12345 variant",
		"Bearer x=1, 12345",
		"Basic dXNlcjpwYXNz variant",
		"Token 12345 variant",
		"Bearer 12345\u2003variant",
		"Bearer 12345,variant",
		"Basic dXNlcjpwYXNz,",
	} {
		request := getRequest(map[string][]string{"Authorization": []string{value}})
		key, err := limitkey.Key(request)
		if _, ok := err.(InvalidKeyError); !ok || key != "" {
			t.Errorf("value %q: expected InvalidKeyError, got key %q, err %v", value, key, err)
		}
	}

	// auth-param credentials may contain spaces; runs of white space are folded
	request := getRequest(map[string][]string{"Authorization": []string{`Digest username="a",  realm="b"`}})
	if key, err := limitkey.Key(request); err != nil || key != `Authorization:digest username="a", realm="b"` {
		t.Errorf("key %q, err %v", key, err)
	}
}

func TestKeysWithoutHeaders(t *testing.T) {

	limitkey := headerLimitKey{
		name: "Authorization",
	}

	// returns custom error when no key is found
	request := getRequest(map[string][]string{
		"X-Forwarded-For": []string{"127.0.0.1"},
	})
	key, err := limitkey.Key(request)
	if key != "" {
		t.Errorf("Expecting empty key when header is not found, but got: %s", key)
	}
	if emptyKeyError, ok := err.(EmptyKeyError); !ok ||
		emptyKeyError.Error() != "LimitKeyType: header. Header Authorization not found in request" {

		t.Error("Failed to return correct error when required Header is not found")
	}
}
