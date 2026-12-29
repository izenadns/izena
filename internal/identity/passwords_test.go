package identity

import (
	"errors"
	"strings"
	"testing"
)

func TestLocalPasswordPolicyUsesCharacterAndByteLimits(t *testing.T) {
	for _, password := range []string{"short", "line\nbreak here", "line\rbreak here", strings.Repeat("\xff", 12), strings.Repeat("界", 25), strings.Repeat("x", 49)} {
		if err := ValidateLocalPassword([]byte(password), 12, 48); !errors.Is(err, ErrInvalidPassword) {
			t.Fatal("invalid password passed the local policy")
		}
	}
	for _, password := range []string{"            ", strings.Repeat("界", 24)} {
		if err := ValidateLocalPassword([]byte(password), 12, 48); err != nil {
			t.Fatal("valid password rejected", err)
		}
	}
}
