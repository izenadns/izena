package session

import (
	"errors"
	"testing"

	"github.com/izenadns/izena/internal/db"
)

func TestSessionChecksDistinguishUnavailableDependenciesFromInactiveUsers(t *testing.T) {
	authority := &fakeOIDC{}
	service, store := newTestService(t, authority)
	user := store.user
	signIn(t, service)
	principal, err := service.Current(t.Context(), "native-session-proof", "")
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
		{name: "user disabled", user: db.UserRecord{ID: user.ID, Status: "disabled"}, want: ErrSessionExpired},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			store.user, store.err = scenario.user, scenario.directoryErr
			authority.validationError = scenario.authorityErr
			if _, err := service.Current(t.Context(), "native-session-proof", ""); !errors.Is(err, scenario.want) {
				t.Errorf("Current() error = %v, want %v", err, scenario.want)
			}
			if _, err := service.Revalidate(t.Context(), principal); !errors.Is(err, scenario.want) {
				t.Errorf("Revalidate() error = %v, want %v", err, scenario.want)
			}
			store.user, store.err = user, nil
			authority.validationError = nil
			current, err := service.Current(t.Context(), "native-session-proof", "")
			if err != nil || current.User.ID != principal.User.ID || current.CSRFToken != principal.CSRFToken {
				t.Fatal("a failed check discarded the original session", err)
			}
		})
	}
}
