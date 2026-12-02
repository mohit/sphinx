package common

import (
	"reflect"
	"testing"
)

func TestHashNoSalt(t *testing.T) {
	msg := "trolling"
	salt := ""
	hashed := Hash(msg, salt)
	if hashed == msg {
		t.Fatal("Hash returned its input unchanged")
	}
	if hashed != Hash(msg, salt) {
		t.Fatal("Hash with no salt is not stable within a process")
	}
	if hashed == Hash("other", salt) {
		t.Fatal("different messages hashed to the same value")
	}
}

func TestHashSalt(t *testing.T) {
	msg := "trolling"
	salt := "myfrontlawn"
	expected := "DVgevtc9sF5A/CTus1Eaknpy2LgKzSFbFNlsM73vgsI="

	hashed := Hash(msg, salt)
	if hashed != expected {
		t.Fatalf("Hashed messages don't match")
	}
}

func TestSortedKeys(t *testing.T) {
	obj := map[string]interface{}{
		"c": 3, "b": 2, "d": 4, "a": 1,
	}

	if reflect.DeepEqual([4]string{"a", "b", "c", "d"}, SortedKeys(obj)) {
		t.Errorf("Expected sorted keys. Found: %#v", SortedKeys(obj))
	}
}
