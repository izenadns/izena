package secrets

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
)

// KeyedDigest computes a purpose-separated digest without exposing the master
// key. Keep derived credentials and admission identities out of logs.
func (key MasterKey) KeyedDigest(purpose string, value []byte) ([]byte, error) {
	derived, err := hkdf.Key(sha256.New, key.key[:], nil, "izena:keyed-digest:v1:"+purpose, sha256.Size)
	if err != nil {
		return nil, ErrInvalidKey
	}
	mac := hmac.New(sha256.New, derived)
	_, _ = mac.Write(value)
	return mac.Sum(nil), nil
}
