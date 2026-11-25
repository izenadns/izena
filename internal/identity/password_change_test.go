package identity

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestPasswordChangeClearsRequirementOnlyAfterDexSuccess(t *testing.T) {
	user := db.UserRecord{IdentityProvider: "local", IdentityProviderKind: "local", ID: uuid.New(), Email: "admin@example.test", NormalizedEmail: "admin@example.test", DisplayName: "Admin", Status: "active", MustChangePassword: true}
	users := &userRepositoryFake{users: []db.UserRecord{user}}
	passwords := &userPasswordFake{}
	service := &UserService{users: users, passwords: passwords}
	for _, test := range []struct{ failure, want error }{
		{ErrInvalidPassword, ErrInvalidPassword},
		{ErrPasswordUnavailable, ErrUserProvisioning},
	} {
		passwords.fail = test.failure
		if err := service.changeLocalPassword(t.Context(), user, []byte("replacement password")); !errors.Is(err, test.want) {
			t.Fatalf("password change = %v, want %v", err, test.want)
		}
		if !users.users[0].MustChangePassword {
			t.Fatal("failed Dex update cleared password requirement")
		}
	}
	passwords.fail = nil
	if err := service.changeLocalPassword(t.Context(), user, []byte("replacement password")); err != nil {
		t.Fatalf("Change() error = %v", err)
	}
	if users.users[0].MustChangePassword {
		t.Fatal("successful password change left requirement set")
	}
}
