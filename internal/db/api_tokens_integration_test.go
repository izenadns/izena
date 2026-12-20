//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestOwnerCredentialDisablePreservesOtherOwnersAndExistingState(t *testing.T) {
	p := repository(t)
	ctx := context.WithoutCancel(t.Context())

	ownerID, otherID := uuid.New(), uuid.New()
	now := time.Now().UTC().Truncate(time.Microsecond)
	earlier := now.Add(-time.Hour)
	for _, id := range []uuid.UUID{ownerID, otherID} {
		if _, err := p.CreateUser(ctx, db.UserRecord{ID: id, Email: id.String() + "@example.test", NormalizedEmail: id.String() + "@example.test", DisplayName: "Credential owner", Status: "active", IdentityProvider: "local"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.DeleteUser(ctx, id) })
		// Owner kinds have independent ID namespaces, even for the same UUID.
		if _, err := p.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: id, Name: id.String(), Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.DeleteGlobalServiceAccount(ctx, id) })
	}

	var personal uuid.UUID
	var records []db.APITokenRecord
	var revoking []db.APITokenRecord
	for _, userOwned := range []bool{true, false} {
		for index := range 6 {
			record := db.APITokenRecord{ID: uuid.New(), Name: "Owner disable", CreatedAt: earlier, Status: db.APITokenActive}
			id := ownerID
			if index == 4 {
				id = otherID
			}
			if userOwned {
				record.UserID = id
				if id == otherID {
					personal = record.ID
				}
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
			if err := p.CreateAPIToken(ctx, record); err != nil {
				t.Fatal(err)
			}
			if index == 3 {
				if _, err := p.SetAPITokenStatus(ctx, record, db.APITokenRevoking, earlier); err != nil {
					t.Fatal(err)
				}
				record.Status = db.APITokenRevoking
				revoking = append(revoking, record)
			}
			records = append(records, record)
		}
	}

	for _, record := range records {
		wrongKind := db.APITokenRecord{ID: record.ID, UserID: record.ServiceAccountID, ServiceAccountID: record.UserID}
		if _, err := p.SetAPITokenStatus(ctx, wrongKind, db.APITokenRevoking, now); !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("token status write from another owner kind = %v, want not found", err)
		}
		if record.Status == db.APITokenProvisioning {
			target := record
			target.Status = ""
			if _, err := p.SetAPITokenStatus(ctx, target, db.APITokenActive, now); !errors.Is(err, db.ErrAPITokenNotFound) {
				t.Fatalf("ordinary enable published an unfinished credential: %v", err)
			}
		}
		accountStatus, tokenStatus, lastUsable, err := p.ServiceAccountTokenState(ctx, ownerID, record.ID)
		if record.ServiceAccountID == ownerID {
			if err != nil || accountStatus != "active" || tokenStatus != record.Status || lastUsable {
				t.Fatalf("owned service account token state = %q, %q, last usable %t, %v", accountStatus, tokenStatus, lastUsable, err)
			}
		} else if !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("token outside the account scope = %v, want not found", err)
		}
		if record.ServiceAccountID != otherID {
			continue
		}
		hasCredential, err := p.ServiceAccountHasUsableCredential(ctx, otherID)
		if err != nil || !hasCredential {
			t.Fatalf("account with enabled credential = %t, %v", hasCredential, err)
		}
		_, _, lastUsable, err = p.ServiceAccountTokenState(ctx, otherID, record.ID)
		if err != nil || !lastUsable {
			t.Fatalf("account's last usable credential = %t, %v", lastUsable, err)
		}
		if _, err := p.SetGlobalServiceAccountStatus(ctx, otherID, "disabled", &now); err != nil {
			t.Fatal(err)
		}
		if _, err := p.SetAPITokenStatus(ctx, record, db.APITokenActive, now); err != nil {
			t.Fatal(err)
		}
		if usable, err := p.ServiceAccountHasUsableCredential(ctx, otherID); err != nil || usable {
			t.Fatalf("disabled account with an enabled credential = %t, %v", usable, err)
		}
		if _, err := p.SetGlobalServiceAccountStatus(ctx, otherID, "active", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.ServiceAccountHasUsableCredential(ctx, uuid.New()); !errors.Is(err, db.ErrServiceAccountNotFound) {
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
		for _, at := range []time.Time{now, now.Add(time.Minute)} {
			if err := owner.disable(ownerID, at); err != nil {
				t.Fatal(owner.name, err)
			}
			for i := range records {
				if owner.matches(records[i]) && records[i].Status == db.APITokenActive {
					records[i].Status = db.APITokenDisabled
					records[i].DisabledAt = &now
				}
				stored, err := p.APITokenByID(ctx, records[i].ID)
				want := records[i].DisabledAt
				if err != nil || stored.Status != records[i].Status || (stored.DisabledAt == nil) != (want == nil) || want != nil && !stored.DisabledAt.Equal(*want) {
					t.Fatalf("%s credential %s disabled_at = %v, %v; want %v", owner.name, records[i].ID, stored.DisabledAt, err, want)
				}
				_, err = p.ActiveAPIToken(ctx, records[i].ID, false)
				if records[i].Status == db.APITokenActive && err != nil || records[i].Status != db.APITokenActive && !errors.Is(err, db.ErrAPITokenNotFound) {
					t.Fatalf("%s credential %s admission with disabled_at %v: %v", owner.name, records[i].ID, want, err)
				}
			}
		}
	}

	disabled, err := p.GlobalServiceAccountByID(ctx, ownerID)
	if err != nil || disabled.Status != "disabled" || disabled.DisabledAt == nil || !disabled.DisabledAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("account state after disable = %+v, %v", disabled, err)
	}
	user, err := p.SetUserStatus(ctx, ownerID, "active", nil)
	if err != nil || user.Status != "active" || user.DisabledAt != nil {
		t.Fatalf("user state after re-enable = %+v, %v", user, err)
	}
	grants, err := p.GrantIdentities(ctx, map[string][]uuid.UUID{"user": {ownerID}, "service_account": {ownerID}})
	if err != nil || len(grants) != 2 || grants[0].Kind != "service_account" || grants[0].Active ||
		grants[0].Name != ownerID.String() || grants[1].Kind != "user" || !grants[1].Active ||
		grants[1].Email != ownerID.String()+"@example.test" {
		t.Fatalf("grant identities lost owner kind or status: %v, %v", grants, err)
	}
	active, err := p.SetGlobalServiceAccountStatus(ctx, ownerID, "active", nil)
	if err != nil || active.Status != "active" || active.DisabledAt != nil {
		t.Fatalf("account state after re-enable = %+v, %v", active, err)
	}
	if err := p.SetUserMustChangePassword(ctx, uuid.New(), true); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("missing user update = %v, want ErrUserNotFound", err)
	}
	if err := p.SetUserMustChangePassword(ctx, otherID, true); err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if record.ServiceAccountID == otherID {
			continue
		}
		if _, err := p.ActiveAPIToken(ctx, record.ID, false); !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("credential %s admitted after owner re-enable or password gate: %v", record.ID, err)
		}
	}
	// A pending deletion leaves the active credential row for cleanup.
	// Admission must still reject it, even with no password gate.
	if err := p.SetUserMustChangePassword(ctx, otherID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ActiveAPIToken(ctx, personal, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.SetUserStatus(ctx, otherID, db.IdentityStatusDeleting, &now); err != nil {
		t.Fatal(err)
	}
	if token, err := p.APITokenByID(ctx, personal); err != nil || token.Status != db.APITokenActive {
		t.Fatal("deletion lost the credential before cleanup", err)
	}
	if _, err := p.ActiveAPIToken(ctx, personal, false); !errors.Is(err, db.ErrAPITokenNotFound) {
		t.Fatal("deleting user retained access", err)
	}
	if _, err := p.SetGlobalServiceAccountStatus(ctx, otherID, db.IdentityStatusDeleting, &now); err != nil {
		t.Fatal(err)
	}
	grants, err = p.GrantIdentities(ctx, map[string][]uuid.UUID{"user": {otherID}, "service_account": {otherID}})
	if err != nil || len(grants) != 2 || grants[0].Active || grants[1].Active {
		t.Fatalf("deleting owners must remain visible but ineligible for grants: %v, %v", grants, err)
	}
	if err := p.DeleteUser(ctx, otherID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.APITokenByID(ctx, personal); !errors.Is(err, db.ErrAPITokenNotFound) {
		t.Fatal("deleted user retained a token row", err)
	}
	for _, record := range revoking {
		if _, err := p.SetAPITokenStatus(ctx, record, db.APITokenActive, now); !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("revoking credential enable = %v; want db.ErrAPITokenNotFound", err)
		}
	}
}
