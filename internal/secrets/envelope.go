// Package secrets contains the small, project-owned primitives used to keep
// credentials out of persistent state and diagnostics.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// MasterKeySize is the size, in bytes, of the configured AES-256 key.
	MasterKeySize = 32

	// CurrentEnvelopeVersion is the on-disk envelope format understood by this
	// release. The version is deliberately separate from ciphertext so future
	// formats can fail closed instead of being guessed.
	CurrentEnvelopeVersion uint8 = 1
)

var (
	ErrInvalidKey         = errors.New("invalid secret master key")
	ErrInvalidEnvelope    = errors.New("invalid secret envelope")
	ErrUnsupportedVersion = errors.New("unsupported secret envelope version")
	ErrTampered           = errors.New("secret envelope authentication failed")
	ErrRandomSource       = errors.New("secret random source unavailable")
)

// MasterKey is an opaque AES-256 key. Its formatting methods intentionally
// never expose key material; callers use project-owned cryptographic operations.
type MasterKey struct {
	key [MasterKeySize]byte
}

// NewMasterKey validates and copies exactly one AES-256 key.
func NewMasterKey(key []byte) (MasterKey, error) {
	if len(key) != MasterKeySize {
		return MasterKey{}, ErrInvalidKey
	}
	var result MasterKey
	copy(result.key[:], key)
	return result, nil
}

func (MasterKey) String() string {
	return RedactedValue
}

func (MasterKey) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, RedactedValue)
}

func (MasterKey) MarshalJSON() ([]byte, error) {
	return json.Marshal(RedactedValue)
}

// Envelope is a versioned AES-GCM ciphertext. Nonce and Ciphertext are
// exported so persistence adapters can store them in their own columns, but
// all diagnostic and JSON representations are redacted.
type Envelope struct {
	Version    uint8  `json:"-"`
	Nonce      []byte `json:"-"`
	Ciphertext []byte `json:"-"`
}

func (e Envelope) String() string {
	return RedactedValue
}

func (e Envelope) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, e.String())
}

// MarshalJSON intentionally omits nonce and ciphertext. Envelopes are not a
// public API representation; persistence adapters should write their fields
// explicitly to the protected database columns.
func (e Envelope) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Version    uint8 `json:"version"`
		Configured bool  `json:"configured"`
	}{Version: e.Version, Configured: e.Version != 0 && len(e.Nonce) != 0 && len(e.Ciphertext) != 0})
}

// Encrypt creates a fresh authenticated envelope for plaintext. Associated
// data is authenticated but never encrypted; callers should include a stable
// resource identity and secret purpose in it.
func (key MasterKey) Encrypt(plaintext, associatedData []byte) (Envelope, error) {
	block, err := aes.NewCipher(key.key[:])
	if err != nil {
		return Envelope{}, ErrInvalidKey
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, ErrInvalidKey
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return Envelope{}, ErrRandomSource
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, associatedData)
	return Envelope{
		Version:    CurrentEnvelopeVersion,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}, nil
}

// Decrypt authenticates and decrypts an envelope. Every malformed, unknown,
// or unauthenticated envelope is rejected without returning partial plaintext.
func (key MasterKey) Decrypt(envelope Envelope, associatedData []byte) ([]byte, error) {
	if envelope.Version != CurrentEnvelopeVersion {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedVersion, envelope.Version)
	}
	block, err := aes.NewCipher(key.key[:])
	if err != nil {
		return nil, ErrInvalidKey
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalidKey
	}
	if len(envelope.Nonce) != gcm.NonceSize() || len(envelope.Ciphertext) < gcm.Overhead() {
		return nil, ErrInvalidEnvelope
	}
	plaintext, err := gcm.Open(nil, envelope.Nonce, envelope.Ciphertext, associatedData)
	if err != nil {
		return nil, ErrTampered
	}
	return plaintext, nil
}
