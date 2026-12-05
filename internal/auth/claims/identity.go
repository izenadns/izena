// Package claims defines verified identity data shared by the authentication
// adapter and the application identity projection. It contains no credentials.
package claims

import (
	"crypto/sha256"
	"strings"
	"unicode"
	"unicode/utf8"
)

// UpstreamKey identifies the verified provider account within this issuer.
func UpstreamKey(issuer, provider, upstreamID string) [sha256.Size]byte {
	return sha256.Sum256([]byte(issuer + "\x00" + provider + "\x00" + upstreamID))
}

type Identity struct {
	Issuer        string
	Provider      string
	AccountID     string // Exact account ID from the verified connector claims.
	Email         string
	EmailVerified bool
	DisplayName   string
	Groups        []string
}

func (i Identity) Valid() bool {
	if !ValidKey(i.Issuer) || !ValidKey(i.AccountID) {
		return false
	}
	return i.Provider == "local" || i.Provider == "oidc" || i.Provider == "ldap"
}

// ValidKey bounds opaque identifiers without normalizing, decoding or linking
// them. Control characters are disallowed, including our hash tuple delimiter.
func ValidKey(value string) bool {
	return value != "" && len(value) <= 2048 && utf8.ValidString(value) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}
