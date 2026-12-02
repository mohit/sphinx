package common

import "testing"

func TestCanonicalHeaderValue(t *testing.T) {
	cases := []struct {
		name, value, expected string
	}{
		{"Authorization", "Bearer abc", "bearer abc"},
		{"authorization", "BEARER\t\tabc ", "bearer abc"},
		{"Proxy-Authorization", "Basic\u00a0abc=", "basic abc="},
		{"Authorization", "Basic\xa0abc\x85", "basic abc"},
		{"Authorization", "Ba\u017fic abc", "basic abc"},
		{"Authorization", "To\u212aen abc", "token abc"},
		{"Authorization", "Bearer ABC", "bearer ABC"},
		{"Authorization", "abc", "abc"},
		{"Authorization", "", ""},
		{"Authorization", `Digest a="1",   b="2"`, `digest a="1", b="2"`},
		{"X-Client-Token", " AbC  dEf\t", "AbC  dEf"},
		{"X-Client-Token", "\xa0abc\u3000", "abc"},
	}
	for _, c := range cases {
		actual, err := CanonicalHeaderValue(c.name, c.value)
		if err != nil || actual != c.expected {
			t.Errorf("%s %q: got %q, %v, want %q", c.name, c.value, actual, err, c.expected)
		}
	}

	for _, value := range []string{
		"Bearer abc def", "Basic abc def", "Bearer a=1, b", "Custom abc def",
		"Basic abc,def", "Bearer abc,", "Custom abc,def", "Custom abc, def",
	} {
		if _, err := CanonicalHeaderValue("Authorization", value); err != ErrAmbiguousCredentials {
			t.Errorf("%q: expected ErrAmbiguousCredentials, got %v", value, err)
		}
	}
}
