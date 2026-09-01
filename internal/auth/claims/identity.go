// Package claims defines verified identity data shared by the authentication
// adapter and the application identity projection. It contains no credentials.
package claims

import (
	"crypto/sha256"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// UpstreamKey identifies the verified provider account within this issuer.
func UpstreamKey(issuer, connectorID, upstreamID string) [sha256.Size]byte {
	return sha256.Sum256([]byte(issuer + "\x00" + connectorID + "\x00" + upstreamID))
}

type Identity struct {
	// UserID is only the reserved Dex-local UUID, never an external identifier.
	UserID        uuid.UUID
	Issuer        string
	Subject       string
	ConnectorID   string
	ProviderKind  string // Configured connector type for a federated identity.
	UpstreamID    string // Opaque user ID from a federated connector.
	Email         string
	EmailVerified bool
	DisplayName   string
}

func (i Identity) Valid() bool {
	if !ValidKey(i.Issuer) || !ValidKey(i.Subject) || !ValidKey(i.ConnectorID) {
		return false
	}
	if i.ConnectorID == "local" {
		return i.UserID != uuid.Nil && i.UpstreamID == ""
	}
	return i.UserID == uuid.Nil && ValidKey(i.UpstreamID) && (i.ProviderKind == "oidc" || i.ProviderKind == "ldap")
}

// ValidKey bounds opaque identifiers without normalizing, decoding or linking
// them. Control characters are disallowed, including our hash tuple delimiter.
func ValidKey(value string) bool {
	if value == "" || len(value) > 2048 || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}
