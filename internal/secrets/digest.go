package secrets

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
)

// KeyedDigest derives a purpose-separated MAC key without exposing the master
// key. It is used for short-lived admission identities, not password verification
// or authentication credentials. Callers must not log the resulting identity.
func (key MasterKey) KeyedDigest(purpose string, value []byte) ([]byte, error) {
	derived, err := hkdf.Key(sha256.New, key.key[:], nil, "izena:keyed-digest:v1:"+purpose, sha256.Size)
	if err != nil {
		return nil, ErrInvalidKey
	}
	mac := hmac.New(sha256.New, derived)
	_, _ = mac.Write(value)
	return mac.Sum(nil), nil
}
