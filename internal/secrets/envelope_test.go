package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func testMasterKey(t *testing.T) MasterKey {
	t.Helper()
	key, err := NewMasterKey(bytes.Repeat([]byte{0x42}, MasterKeySize))
	if err != nil {
		t.Fatalf("NewMasterKey() error = %v", err)
	}
	return key
}

func TestEnvelopeRoundTripArbitraryBytes(t *testing.T) {
	key := testMasterKey(t)
	plaintext := []byte{0, 1, 2, 0xff, 0, 42}
	aad := []byte("pdns-server/00000000-0000-0000-0000-000000000001/api-key")

	envelope, err := key.Encrypt(plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	decrypted, err := key.Decrypt(envelope, aad)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("Decrypt() = %x, want %x", decrypted, plaintext)
	}
	decrypted[0] = 99
	if bytes.Equal(envelope.Ciphertext, decrypted) {
		t.Fatal("decryption result unexpectedly aliases envelope data")
	}
}

func TestEnvelopeUsesFreshNonce(t *testing.T) {
	key := testMasterKey(t)
	one, err := key.Encrypt([]byte("same"), []byte("server/api-key"))
	if err != nil {
		t.Fatalf("first Encrypt() error = %v", err)
	}
	two, err := key.Encrypt([]byte("same"), []byte("server/api-key"))
	if err != nil {
		t.Fatalf("second Encrypt() error = %v", err)
	}
	if bytes.Equal(one.Nonce, two.Nonce) || bytes.Equal(one.Ciphertext, two.Ciphertext) {
		t.Fatal("same plaintext produced the same envelope twice")
	}
}

func TestEnvelopeTamperingFailsClosed(t *testing.T) {
	key := testMasterKey(t)
	envelope, err := key.Encrypt([]byte("canary-secret"), []byte("server/api-key"))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	tests := []struct {
		name string
		edit func(Envelope) Envelope
		want error
	}{
		{
			name: "ciphertext",
			edit: func(value Envelope) Envelope {
				value.Ciphertext = append([]byte(nil), value.Ciphertext...)
				value.Ciphertext[0] ^= 1
				return value
			},
			want: ErrTampered,
		},
		{
			name: "nonce",
			edit: func(value Envelope) Envelope {
				value.Nonce = append([]byte(nil), value.Nonce...)
				value.Nonce[0] ^= 1
				return value
			},
			want: ErrTampered,
		},
		{
			name: "aad",
			edit: func(value Envelope) Envelope { return value },
			want: ErrTampered,
		},
		{
			name: "version",
			edit: func(value Envelope) Envelope {
				value.Version++
				return value
			},
			want: ErrUnsupportedVersion,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			associatedData := []byte("server/api-key")
			if test.name == "aad" {
				associatedData = []byte("server/other-secret")
			}
			_, err := key.Decrypt(test.edit(envelope), associatedData)
			if !errors.Is(err, test.want) {
				t.Fatalf("Decrypt() error = %v, want errors.Is(..., %v)", err, test.want)
			}
			if strings.Contains(err.Error(), "canary-secret") {
				t.Fatalf("error leaked plaintext: %v", err)
			}
		})
	}
}

func TestMasterKeyValidationAndRedaction(t *testing.T) {
	if _, err := NewMasterKey([]byte("too short")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewMasterKey() error = %v, want ErrInvalidKey", err)
	}
	key := testMasterKey(t)
	for _, formatted := range []string{fmt.Sprintf("%v", key), fmt.Sprintf("%+v", key), fmt.Sprintf("%#v", key), fmt.Sprintf("%q", key)} {
		if strings.Contains(formatted, "42") {
			t.Fatalf("master key formatting leaked key material: %s", formatted)
		}
	}
	encodedJSON, err := json.Marshal(key)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if strings.Contains(string(encodedJSON), "42") {
		t.Fatalf("master key JSON leaked key material: %s", encodedJSON)
	}
}

func FuzzEnvelopeDecryptNeverReturnsPlaintextOnFailure(f *testing.F) {
	key, err := NewMasterKey(bytes.Repeat([]byte{0x42}, MasterKeySize))
	if err != nil {
		f.Fatalf("NewMasterKey() error = %v", err)
	}
	envelope, err := key.Encrypt([]byte("fuzz-canary"), []byte("server/api-key"))
	if err != nil {
		f.Fatalf("Encrypt() error = %v", err)
	}
	f.Add(envelope.Version, envelope.Nonce, envelope.Ciphertext, []byte("server/api-key"))
	f.Fuzz(func(t *testing.T, version uint8, nonce, ciphertext, aad []byte) {
		candidate := Envelope{Version: version, Nonce: nonce, Ciphertext: ciphertext}
		plaintext, err := key.Decrypt(candidate, aad)
		if err == nil {
			return
		}
		if len(plaintext) != 0 {
			t.Fatalf("failed decryption returned plaintext")
		}
		if strings.Contains(err.Error(), "fuzz-canary") {
			t.Fatalf("decryption error leaked plaintext: %v", err)
		}
	})
}
