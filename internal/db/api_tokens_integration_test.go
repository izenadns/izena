//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
)

func TestOwnerCredentialDisablePreservesOtherOwnersAndExistingState(t *testing.T) {
	ctx := context.Background()
	p, err := db.NewPool(integrationDatabaseURL(t), config.DatabaseConfig{
		MaxConns: 2, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close(ctx) })
	if err := migrations.NewRunnerWithTimeout(p, 20*time.Second).Run(ctx); err != nil {
		t.Fatal(err)
	}

	ownerID, otherID := uuid.New(), uuid.New()
	now := time.Now().UTC().Truncate(time.Microsecond)
	earlier := now.Add(-time.Hour)
	for _, id := range []uuid.UUID{ownerID, otherID} {
		if _, err := p.CreateUser(ctx, db.UserRecord{ID: id, Email: id.String() + "@example.test", NormalizedEmail: id.String() + "@example.test", DisplayName: "Credential owner", Status: "active", IdentityProvider: "local", IdentityProviderKind: "local"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.DeleteUser(ctx, id) })
		// Owner kinds have independent ID namespaces, even for the same UUID.
		if _, err := p.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: id, Name: id.String(), Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.DeleteGlobalServiceAccount(ctx, id) })
	}

	var records []db.APITokenRecord
	var revokingIDs []uuid.UUID
	for _, userOwned := range []bool{true, false} {
		for index := range 6 {
			record := db.APITokenRecord{ID: uuid.New(), Name: "Owner disable", CreatedAt: earlier, Status: db.APITokenActive}
			id := ownerID
			if index == 4 {
				id = otherID
			}
			if userOwned {
				record.UserID = id
			} else {
				record.ServiceAccountID = id
			}
			if index == 2 || index == 3 {
				record.Status = db.APITokenDisabled
				record.DisabledAt = &earlier
			}
			if index == 5 {
				record.Status = db.APITokenProvisioning
			}
			if _, err := p.CreateAPIToken(ctx, record); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.DeleteAPIToken(ctx, record.ID) })
			if index == 3 {
				if err := p.BeginAPITokenRevocation(ctx, record.ID, earlier); err != nil {
					t.Fatal(err)
				}
				record.Status = db.APITokenRevoking
				revokingIDs = append(revokingIDs, record.ID)
			}
			records = append(records, record)
		}
	}

	for _, record := range records {
		accountStatus, tokenStatus, err := p.ServiceAccountTokenState(ctx, ownerID, record.ID)
		if record.ServiceAccountID == ownerID {
			if err != nil || accountStatus != "active" || tokenStatus != record.Status {
				t.Fatalf("owned service account token state = %q, %q, %v", accountStatus, tokenStatus, err)
			}
		} else if !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("token outside the account scope = %v, want not found", err)
		}
		if record.ServiceAccountID != otherID {
			continue
		}
		hasCredential, err := p.ServiceAccountHasUsableCredential(ctx, otherID, uuid.Nil)
		if err != nil || !hasCredential {
			t.Fatalf("account with enabled credential = %t, %v", hasCredential, err)
		}
		hasOther, err := p.ServiceAccountHasUsableCredential(ctx, otherID, record.ID)
		if err != nil || hasOther {
			t.Fatalf("account excluding its only credential = %t, %v", hasOther, err)
		}
		if _, err := p.SetGlobalServiceAccountStatus(ctx, otherID, "disabled", &now); err != nil {
			t.Fatal(err)
		}
		if _, err := p.EnableAPIToken(ctx, record.ID); err != nil {
			t.Fatal(err)
		}
		if usable, err := p.ServiceAccountHasUsableCredential(ctx, otherID, uuid.Nil); err != nil || usable {
			t.Fatalf("disabled account with an enabled credential = %t, %v", usable, err)
		}
		if _, err := p.SetGlobalServiceAccountStatus(ctx, otherID, "active", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.ServiceAccountHasUsableCredential(ctx, uuid.New(), uuid.Nil); !errors.Is(err, db.ErrServiceAccountNotFound) {
		t.Fatalf("missing service account = %v, want not found", err)
	}

	for _, owner := range []struct {
		name    string
		disable func(uuid.UUID, time.Time) error
		matches func(db.APITokenRecord) bool
	}{
		{"user", func(id uuid.UUID, at time.Time) error {
			_, err := p.SetUserStatus(ctx, id, "disabled", &at)
			return err
		}, func(record db.APITokenRecord) bool { return record.UserID == ownerID }},
		{"service account", func(id uuid.UUID, at time.Time) error {
			_, err := p.SetGlobalServiceAccountStatus(ctx, id, "disabled", &at)
			return err
		}, func(record db.APITokenRecord) bool { return record.ServiceAccountID == ownerID }},
	} {
		t.Run(owner.name, func(t *testing.T) {
			for _, at := range []time.Time{now, now.Add(time.Minute)} {
				if err := owner.disable(ownerID, at); err != nil {
					t.Fatal(err)
				}
				for i := range records {
					if owner.matches(records[i]) && records[i].Status == db.APITokenActive {
						records[i].Status = db.APITokenDisabled
						records[i].DisabledAt = &now
					}
					stored, err := p.APITokenByID(ctx, records[i].ID)
					want := records[i].DisabledAt
					if err != nil || stored.Status != records[i].Status || (stored.DisabledAt == nil) != (want == nil) || want != nil && !stored.DisabledAt.Equal(*want) {
						t.Fatalf("credential %s disabled_at = %v, %v; want %v", records[i].ID, stored.DisabledAt, err, want)
					}
					_, err = p.ActiveAPIToken(ctx, records[i].ID)
					if records[i].Status == db.APITokenActive && err != nil || records[i].Status != db.APITokenActive && !errors.Is(err, db.ErrAPITokenNotFound) {
						t.Fatalf("credential %s admission with disabled_at %v: %v", records[i].ID, want, err)
					}
				}
			}
		})
	}

	disabled, err := p.GlobalServiceAccountByID(ctx, ownerID)
	if err != nil || disabled.Status != "disabled" || disabled.DisabledAt == nil || !disabled.DisabledAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("account state after disable = %+v, %v", disabled, err)
	}
	active, err := p.SetGlobalServiceAccountStatus(ctx, ownerID, "active", nil)
	if err != nil || active.Status != "active" || active.DisabledAt != nil {
		t.Fatalf("account state after re-enable = %+v, %v", active, err)
	}
	user, err := p.SetUserStatus(ctx, ownerID, "active", nil)
	if err != nil || user.Status != "active" || user.DisabledAt != nil {
		t.Fatalf("user state after re-enable = %+v, %v", user, err)
	}
	if err := p.SetUserMustChangePassword(ctx, otherID, true); err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if record.ServiceAccountID == otherID {
			continue
		}
		if _, err := p.ActiveAPIToken(ctx, record.ID); !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("credential %s admitted after owner re-enable or password gate: %v", record.ID, err)
		}
	}
	for _, id := range revokingIDs {
		if _, err := p.EnableAPIToken(ctx, id); !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("revoking credential enable = %v; want ErrAPITokenNotFound", err)
		}
	}
}
