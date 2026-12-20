package secrets

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

func TestSecretRedactsEveryDiagnosticRepresentation(t *testing.T) {
	key := testMasterKey(t)
	secret := NewSecret([]byte("TEST-SECRET-DO-NOT-LEAK"))
	envelope, err := key.Encrypt(secret.Bytes(), []byte("credential/api-key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		value  any
		public any
	}{
		{secret, RedactedValue},
		{key, RedactedValue},
		{envelope, map[string]any{"version": float64(envelope.Version), "configured": true}},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			if fmt.Sprintf(verb, test.value) != RedactedValue {
				t.Errorf("%T did not redact format %s", test.value, verb)
			}
		}
		encoded, err := json.Marshal(test.value)
		var public any
		if err != nil || json.Unmarshal(encoded, &public) != nil || !reflect.DeepEqual(public, test.public) {
			t.Errorf("%T did not redact JSON", test.value)
		}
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
