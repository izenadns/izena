package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/auth/claims"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestEveryBrowserRequestRequiresAuthorityApproval(t *testing.T) {
	id := uuid.New()
	oidc := &fakeOIDC{identity: claims.Identity{UserID: id}}
	service, _, _ := newTestService(t, oidc)
	setTestUser(service, db.UserRecord{ID: id, Status: "active"})
	start, err := service.BeginLogin(context.Background(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	login, err := service.CompleteLogin(context.Background(), oidc.state, "code", start.Binding, testBrowserFlow, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := service.Current(context.Background(), login.Token, "native-session-proof"); err != nil {
			t.Fatal(err)
		}
	}
	if oidc.validationCalls != 3 {
		t.Fatal("successful authority decisions were cached")
	}
	oidc.validationError = errors.New("authority unavailable or inactive")
	if _, err := service.Current(context.Background(), login.Token, "native-session-proof"); !errors.Is(err, oidc.validationError) {
		t.Fatal("application session bypassed the identity authority")
	}
}

func TestBrowserBindingCannotAuthenticateAnotherNativeSession(t *testing.T) {
	id := uuid.New()
	authority := &fakeOIDC{identity: claims.Identity{UserID: id}}
	service, _, _ := newTestService(t, authority)
	setTestUser(service, db.UserRecord{ID: id, Status: "active"})
	start, err := service.BeginLogin(t.Context(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	login, err := service.CompleteLogin(t.Context(), authority.state, "code", start.Binding, testBrowserFlow, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Current(t.Context(), login.Token, ""); !errors.Is(err, ErrSessionExpired) {
		t.Fatal("the application binding authenticated without Dex", err)
	}
	authority.native.ID = "another-session"
	if _, err := service.Current(t.Context(), login.Token, "native-session-proof"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("a binding was reused with another native session", err)
	}
}

func TestSessionActivityUsesTheNativeDeadline(t *testing.T) {
	id := uuid.New()
	authority := &fakeOIDC{identity: claims.Identity{UserID: id}}
	service, _, _ := newTestService(t, authority)
	setTestUser(service, db.UserRecord{ID: id, Status: "active"})
	start, err := service.BeginLogin(t.Context(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	login, err := service.CompleteLogin(t.Context(), authority.state, "code", start.Binding, testBrowserFlow, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	principal, err := service.Current(t.Context(), login.Token, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	original := authority.native
	now := service.now().Add(30 * time.Minute)
	service.clock = func() time.Time { return now }
	if _, err := service.Current(t.Context(), login.Token, "native-session-proof"); err != nil {
		t.Fatal(err)
	}
	if !authority.native.IdleExpiresAt.Equal(original.IdleExpiresAt) {
		t.Fatal("passive authentication counted as activity")
	}
	lifetime, err := service.RecordActivity(t.Context(), principal)
	if err != nil || !lifetime.IdleExpiresAt.Equal(now.Add(time.Hour)) || !lifetime.AbsoluteExpiresAt.Equal(original.AbsoluteExpiresAt) {
		t.Fatal("activity did not preserve the native maximum lifetime", err)
	}
	now = lifetime.IdleExpiresAt
	if _, err := service.RecordActivity(t.Context(), principal); !errors.Is(err, ErrSessionExpired) {
		t.Fatal("a stale authenticated request revived an expired native session", err)
	}
}

func TestSessionChecksDistinguishUnavailableDependenciesFromInactiveUsers(t *testing.T) {
	id := uuid.New()
	user := db.UserRecord{ID: id, Status: "active"}
	authority := &fakeOIDC{identity: claims.Identity{UserID: id}}
	service, _, sessions := newTestService(t, authority)
	setTestUser(service, user)
	start, err := service.BeginLogin(t.Context(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	login, err := service.CompleteLogin(t.Context(), authority.state, "code", start.Binding, testBrowserFlow, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	principal, err := service.Current(t.Context(), login.Token, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name         string
		user         db.UserRecord
		directoryErr error
		authorityErr error
		want         error
	}{
		{name: "directory unavailable", user: user, directoryErr: errors.New("directory unavailable"), want: ErrOIDCProvider},
		{name: "authority unavailable", user: user, authorityErr: ErrOIDCProvider, want: ErrOIDCProvider},
		{name: "user deleted", directoryErr: db.ErrSessionNotFound, want: ErrSessionExpired},
		{name: "user disabled", user: db.UserRecord{ID: id, Status: "disabled"}, want: ErrSessionExpired},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			sessions.user, sessions.err = scenario.user, scenario.directoryErr
			authority.validationError = scenario.authorityErr
			if _, err := service.Current(t.Context(), login.Token, "native-session-proof"); !errors.Is(err, scenario.want) {
				t.Errorf("Current() error = %v, want %v", err, scenario.want)
			}
			if _, err := service.Revalidate(t.Context(), principal); !errors.Is(err, scenario.want) {
				t.Errorf("Revalidate() error = %v, want %v", err, scenario.want)
			}
			sessions.user, sessions.err = user, nil
			authority.validationError = nil
			current, err := service.Current(t.Context(), login.Token, "native-session-proof")
			if err != nil || current.Lifetime.ID != principal.Lifetime.ID || current.CSRFToken != principal.CSRFToken {
				t.Fatal("a failed check discarded the original session", err)
			}
		})
	}
}
