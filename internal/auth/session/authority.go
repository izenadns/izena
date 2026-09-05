package session

import (
	"context"
	"time"
)

// AuthoritySession describes the canonical identity-provider session. Izena's
// browser binding has no independent authentication lifetime.
type AuthoritySession struct {
	ID                string
	Subject           string
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
}

type BrowserAuthority interface {
	// A native session ID remains bound to one subject.
	CurrentSession(context.Context, string, bool) (AuthoritySession, error)
	RevokeBrowserSession(context.Context, string) error
}
