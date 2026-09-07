package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestPasswordChangeServiceClearsRequirementOnlyAfterDexSuccess(t *testing.T) {
	user := db.UserRecord{IdentityProvider: "local", IdentityProviderKind: "local", ID: uuid.New(), Email: "admin@example.test", NormalizedEmail: "admin@example.test", DisplayName: "Admin", Status: "active", MustChangePassword: true}
	users := &bootstrapUsers{users: []db.UserRecord{user}}
	passwords := &bootstrapPasswords{fail: true}
	service, err := NewPasswordChangeService(users, passwords, &testPasswordLocker{})
	if err != nil {
		t.Fatalf("NewPasswordChangeService() error = %v", err)
	}
	if err := service.Change(context.Background(), []byte("new correct password"), testSessionFor(user)); err == nil {
		t.Fatal("Change() succeeded despite Dex failure")
	}
	if !users.users[0].MustChangePassword {
		t.Fatal("failed Dex update cleared password requirement")
	}
	passwords.fail = false
	if err := service.Change(context.Background(), []byte("new correct password"), testSessionFor(user)); err != nil {
		t.Fatalf("Change() error = %v", err)
	}
	if users.users[0].MustChangePassword {
		t.Fatal("successful password change left requirement set")
	}
}

func TestPasswordChangeServiceRejectsEmptyPassword(t *testing.T) {
	user := db.UserRecord{IdentityProvider: "local", IdentityProviderKind: "local", ID: uuid.New(), Email: "admin@example.test", NormalizedEmail: "admin@example.test", DisplayName: "Admin", Status: "active", MustChangePassword: true}
	users := &bootstrapUsers{users: []db.UserRecord{user}}
	passwords := &bootstrapPasswords{}
	service, err := NewPasswordChangeService(users, passwords, &testPasswordLocker{})
	if err != nil {
		t.Fatalf("NewPasswordChangeService() error = %v", err)
	}
	if err := service.Change(context.Background(), nil, testSessionFor(user)); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("Change(nil) error = %v, want ErrInvalidPassword", err)
	}
	if !users.users[0].MustChangePassword {
		t.Fatal("empty password cleared password requirement")
	}
	if len(passwords.updates) != 0 {
		t.Fatal("empty password invoked Dex update")
	}
}
