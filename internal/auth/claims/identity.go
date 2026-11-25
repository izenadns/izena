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
func UpstreamKey(issuer, connectorID, upstreamID string) [sha256.Size]byte {
	return sha256.Sum256([]byte(issuer + "\x00" + connectorID + "\x00" + upstreamID))
}

type Identity struct {
	Issuer        string
	ConnectorID   string
	ProviderKind  string
	AccountID     string // Exact account ID from the verified connector claims.
	Email         string
	EmailVerified bool
	DisplayName   string
}

func (i Identity) Valid() bool {
	if !ValidKey(i.Issuer) || !ValidKey(i.ConnectorID) || !ValidKey(i.AccountID) {
		return false
	}
	if i.ConnectorID == "local" {
		return i.ProviderKind == "local"
	}
	return i.ProviderKind == "oidc" || i.ProviderKind == "ldap"
}

// ValidKey bounds opaque identifiers without normalizing, decoding or linking
// them. Control characters are disallowed, including our hash tuple delimiter.
func ValidKey(value string) bool {
	return value != "" && len(value) <= 2048 && utf8.ValidString(value) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}
