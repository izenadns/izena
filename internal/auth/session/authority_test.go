package session

import (
	"errors"
	"testing"

	"github.com/izenadns/izena/internal/db"
)

func TestSessionChecksDistinguishUnavailableDependenciesFromInactiveUsers(t *testing.T) {
	service, store, authority := testService(t)
	user := store.owner
	signIn(t, service)
	principal, err := service.Current(t.Context(), "cookie", "")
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
		{name: "user disabled", user: db.UserRecord{ID: user.ID, IdentityProvider: user.IdentityProvider, Status: "disabled"}, want: ErrUnauthenticated},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			store.owner, store.bindingError = scenario.user, scenario.directoryErr
			authority.validationError = scenario.authorityErr
			if _, err := service.Current(t.Context(), "cookie", ""); !errors.Is(err, scenario.want) {
				t.Errorf("Current() error = %v, want %v", err, scenario.want)
			}
			if _, err := service.Revalidate(t.Context(), principal); !errors.Is(err, scenario.want) {
				t.Errorf("Revalidate() error = %v, want %v", err, scenario.want)
			}
			store.owner, store.bindingError = user, nil
			authority.validationError = nil
			current, err := service.Current(t.Context(), "cookie", "")
			if err != nil || current.User.ID != principal.User.ID || current.CSRFToken != principal.CSRFToken {
				t.Fatal("a failed check discarded the original session", err)
			}
		})
	}
}
