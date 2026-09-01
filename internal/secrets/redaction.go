package secrets

import (
	"encoding/json"
	"fmt"
	"io"
)

const RedactedValue = "[REDACTED]"

// Secret is an owned copy of sensitive bytes. Its public representations are
// always redacted; Bytes is intended for the short-lived operation that needs
// the value and returns another copy so callers cannot mutate the wrapper.
type Secret struct {
	value []byte
}

// NewSecret copies value into a redacting secret wrapper.
func NewSecret(value []byte) Secret {
	return Secret{value: append([]byte(nil), value...)}
}

func (s Secret) Bytes() []byte {
	return append([]byte(nil), s.value...)
}

func (s Secret) IsZero() bool {
	return len(s.value) == 0
}

func (s Secret) String() string {
	return RedactedValue
}

func (s Secret) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, RedactedValue)
}

func (s Secret) MarshalJSON() ([]byte, error) {
	return json.Marshal(RedactedValue)
}

func (s Secret) MarshalText() ([]byte, error) {
	return []byte(RedactedValue), nil
}
