package secrets

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestSecretRedactsEveryDiagnosticRepresentation(t *testing.T) {
	const canary = "TEST-PDNS-KEY-DO-NOT-LEAK"
	secret := NewSecret([]byte(canary))
	for _, formatted := range []string{
		fmt.Sprintf("%v", secret),
		fmt.Sprintf("%+v", secret),
		fmt.Sprintf("%#v", secret),
		fmt.Sprintf("%s", secret),
		fmt.Sprintf("%q", secret),
		fmt.Sprintf("%x", secret),
	} {
		if strings.Contains(formatted, canary) || formatted != RedactedValue {
			t.Fatalf("secret formatting = %q, want redacted placeholder", formatted)
		}
	}
	encoded, err := json.Marshal(secret)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if strings.Contains(string(encoded), canary) || string(encoded) != `"[REDACTED]"` {
		t.Fatalf("secret JSON = %s, want redacted placeholder", encoded)
	}
}

func TestEnvelopeRedactsCiphertextAndPlaintext(t *testing.T) {
	const canary = "TEST-PDNS-KEY-DO-NOT-LEAK"
	key, err := NewMasterKey(bytes.Repeat([]byte{0x33}, MasterKeySize))
	if err != nil {
		t.Fatalf("NewMasterKey() error = %v", err)
	}
	envelope, err := key.Encrypt([]byte(canary), []byte("server/api-key"))
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	for _, formatted := range []string{fmt.Sprintf("%v", envelope), fmt.Sprintf("%+v", envelope), fmt.Sprintf("%#v", envelope)} {
		if strings.Contains(formatted, canary) || strings.Contains(formatted, string(envelope.Ciphertext)) {
			t.Fatalf("envelope formatting leaked secret: %s", formatted)
		}
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if strings.Contains(string(encoded), canary) || strings.Contains(string(encoded), string(envelope.Ciphertext)) {
		t.Fatalf("envelope JSON leaked secret: %s", encoded)
	}
}

func TestSecretCopiesInputAndOutput(t *testing.T) {
	input := []byte("bootstrap-password")
	secret := NewSecret(input)
	input[0] = 'X'
	output := secret.Bytes()
	output[0] = 'Y'
	if string(secret.Bytes()) != "bootstrap-password" {
		t.Fatalf("secret was aliased by input/output slices: %q", secret.Bytes())
	}
}
