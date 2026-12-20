package secrets

import (
	"bytes"
	"errors"
	"testing"
)

func TestKeyedDigestsAreStableAndSeparateKeyPurposeAndIdentity(t *testing.T) {
	if _, err := NewMasterKey(make([]byte, MasterKeySize-1)); !errors.Is(err, ErrInvalidKey) {
		t.Fatal("expected invalid master key length")
	}
	first := testMasterKey(t)
	second, err := NewMasterKey(bytes.Repeat([]byte{0x21}, MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := first.KeyedDigest("admission", []byte("192.0.2.1"))
	if err != nil || len(baseline) != 32 {
		t.Fatal("invalid keyed digest")
	}
	repeated, err := first.KeyedDigest("admission", []byte("192.0.2.1"))
	if err != nil || !bytes.Equal(baseline, repeated) {
		t.Fatal("replicas cannot share an admission identity")
	}
	for _, variant := range []struct {
		key               MasterKey
		purpose, identity string
	}{
		{first, "other-purpose", "192.0.2.1"}, {first, "admission", "192.0.2.2"}, {second, "admission", "192.0.2.1"},
	} {
		digest, err := variant.key.KeyedDigest(variant.purpose, []byte(variant.identity))
		if err != nil || bytes.Equal(digest, baseline) {
			t.Fatal("admission identity was not separated by key, purpose or input")
		}
	}
}
