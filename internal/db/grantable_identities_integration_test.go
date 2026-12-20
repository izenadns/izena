//go:build integration

package db_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestDirectorySearchAndGrantIdentities(t *testing.T) {
	p := repository(t)
	ctx := t.Context()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	ctx = db.WithTransaction(ctx, tx)
	prefix := uuid.NewString()
	for n := 1; n <= 1002; n++ {
		email := fmt.Sprintf("%s%d@example.test", prefix, n)
		_, err := p.CreateUser(ctx, db.UserRecord{
			ID: uuid.New(), Email: email, NormalizedEmail: email, DisplayName: fmt.Sprintf("%s user %04d", prefix, n),
			Status: "active", IdentityProvider: "local",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sharedName := prefix + " shared"
	user, err := p.CreateUser(ctx, db.UserRecord{
		ID: uuid.New(), Email: "emailonly" + prefix + "@example.test", NormalizedEmail: "emailonly" + prefix + "@example.test",
		DisplayName: sharedName, Status: "active", IdentityProvider: "local",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	group, err := p.CreateGroup(ctx, db.GroupRecord{ID: uuid.New(), Name: sharedName, Description: "Équipe İ K " + prefix, CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	groups, err := p.ListGroups(ctx, "équipe i k "+prefix, 1, 0)
	if err != nil || groups.Total != 1 || len(groups.Items) != 1 || groups.Items[0].ID != group.ID {
		t.Fatalf("Unicode description search = %+v, %v, want group %s", groups, err, group.ID)
	}
	account, err := p.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: uuid.New(), Name: sharedName, Description: "botneedle" + prefix, Status: "active", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := p.CreateUser(ctx, db.UserRecord{
		ID: uuid.New(), Email: "disabled" + prefix + "@example.test", NormalizedEmail: "disabled" + prefix + "@example.test",
		DisplayName: prefix + " disabled", Status: "disabled", IdentityProvider: "local",
	})
	if err != nil {
		t.Fatal(err)
	}
	excluded, err := p.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: uuid.New(), Name: prefix + " disabled", Status: "disabled", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	deleting, err := p.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: uuid.New(), Name: prefix + " deleting", Status: db.IdentityStatusDeleting, CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	// The excluded account's ID was requested only as a group.
	identities, err := p.GrantIdentities(ctx, map[string][]uuid.UUID{
		"group": {group.ID, excluded.ID}, "service_account": {account.ID, deleting.ID}, "user": {user.ID, disabled.ID},
	})
	if err != nil || len(identities) != 5 ||
		identities[0] != (db.GrantIdentityRecord{ID: group.ID, Kind: "group", Name: group.Name, Active: true}) ||
		!slices.Contains(identities, db.GrantIdentityRecord{ID: account.ID, Kind: "service_account", Name: account.Name, Active: true}) ||
		!slices.Contains(identities, db.GrantIdentityRecord{ID: deleting.ID, Kind: "service_account", Name: deleting.Name}) ||
		!slices.Contains(identities, db.GrantIdentityRecord{ID: user.ID, Kind: "user", Name: user.DisplayName, Email: user.Email, Active: true}) ||
		!slices.Contains(identities, db.GrantIdentityRecord{ID: disabled.ID, Kind: "user", Name: disabled.DisplayName, Email: disabled.Email}) {
		t.Fatalf("mixed grant identities = %+v, error=%v", identities, err)
	}
	items, total, err := p.ListGrantableIdentities(ctx, prefix, "", 2, 0)
	if err != nil || total != 1005 || len(items) != 2 || items[0].ID != group.ID || items[1].ID != account.ID {
		t.Fatalf("first mixed page = %+v, total=%d, error=%v", items, total, err)
	}
	items, total, err = p.ListGrantableIdentities(ctx, prefix, "", 2, 2)
	if err != nil || total != 1005 || len(items) != 2 || items[0].ID != user.ID || items[1].Name != prefix+" user 0001" {
		t.Fatalf("second mixed page = %+v, total=%d, error=%v", items, total, err)
	}
	items, total, err = p.ListGrantableIdentities(ctx, prefix, "", 2, 1004)
	if err != nil || total != 1005 || len(items) != 1 || items[0].Name != prefix+" user 1002" {
		t.Fatalf("final page = %+v, total=%d, error=%v", items, total, err)
	}
	items, total, err = p.ListGrantableIdentities(ctx, prefix, "", 2, 1005)
	if err != nil || total != 1005 || len(items) != 0 {
		t.Fatalf("past final page = %+v, total=%d, error=%v", items, total, err)
	}
	for _, test := range []struct {
		search string
		id     uuid.UUID
	}{
		{search: strings.ToUpper("emailonly" + prefix), id: user.ID},
		{search: "équipe i k " + prefix, id: group.ID},
		{search: "botneedle" + prefix, id: account.ID},
	} {
		items, total, err := p.ListGrantableIdentities(ctx, test.search, "", 50, 0)
		if err != nil || total != 1 || len(items) != 1 || items[0].ID != test.id {
			t.Fatalf("search %q = %+v, total=%d, error=%v", test.search, items, total, err)
		}
	}
	items, total, err = p.ListGrantableIdentities(ctx, sharedName, "service_account", 1, 0)
	if err != nil || total != 1 || len(items) != 1 || items[0].ID != account.ID {
		t.Fatalf("filtered service accounts = %+v, total=%d, error=%v", items, total, err)
	}
	t.Run("directory searches treat special characters literally", func(t *testing.T) {
		literals := []string{"%", "_", "\\", "' OR true --"}
		// Seed all cases first so a wildcard can also match the other rows.
		key := prefix + " Match "
		for _, literal := range literals {
			for _, status := range []string{"active", "disabled"} {
				name := "Test " + key + literal + " " + status
				email := uuid.NewString() + "@example.test"
				if _, err := p.CreateUser(ctx, db.UserRecord{
					ID: uuid.New(), Email: email, NormalizedEmail: email, DisplayName: name,
					Status: status, IdentityProvider: "local",
				}); err != nil {
					t.Fatal(err)
				}
				if _, err := p.CreateGroup(ctx, db.GroupRecord{ID: uuid.New(), Name: name, CreatedAt: now, UpdatedAt: now}); err != nil {
					t.Fatal(err)
				}
				if _, err := p.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: uuid.New(), Name: name, Status: status, CreatedAt: now, UpdatedAt: now}); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, literal := range literals {
			t.Run(literal, func(t *testing.T) {
				search := strings.ToUpper(key + literal)
				name := "Test " + key + literal + " "
				users, total, err := p.ListUsers(ctx, search, "active", 1, 0)
				if err != nil || total != 1 || len(users) != 1 || users[0].Status != "active" || users[0].DisplayName != name+"active" {
					t.Errorf("active users matching %q = %+v, total=%d, error=%v", search, users, total, err)
				}
				var userID, groupID, accountID uuid.UUID
				for offset := range 2 {
					users, total, err := p.ListUsers(ctx, search, "", 1, offset)
					if err != nil || total != 2 || len(users) != 1 || users[0].ID == userID || !strings.HasPrefix(users[0].DisplayName, name) {
						t.Fatalf("users matching %q at offset %d = %+v, total=%d, error=%v", search, offset, users, total, err)
					}
					groups, err := p.ListGroups(ctx, search, 1, offset)
					if err != nil || groups.Total != 2 || len(groups.Items) != 1 || groups.Items[0].ID == groupID || !strings.HasPrefix(groups.Items[0].Name, name) {
						t.Fatalf("groups matching %q at offset %d = %+v, error=%v", search, offset, groups, err)
					}
					accounts, total, err := p.ListGlobalServiceAccounts(ctx, search, 1, offset)
					if err != nil || total != 2 || len(accounts) != 1 || accounts[0].ID == accountID || !strings.HasPrefix(accounts[0].Name, name) {
						t.Fatalf("service accounts matching %q at offset %d = %+v, total=%d, error=%v", search, offset, accounts, total, err)
					}
					userID, groupID, accountID = users[0].ID, groups.Items[0].ID, accounts[0].ID
				}
				choices, total, err := p.ListGrantableIdentities(ctx, search, "", 2, 1)
				if err != nil || total != 4 || len(choices) != 2 || choices[0].Kind != "service_account" || choices[1].Kind != "user" ||
					choices[0].Name != name+"active" || choices[1].Name != name+"active" {
					t.Errorf("grantable identities matching %q at offset 1 = %+v, total=%d, error=%v", search, choices, total, err)
				}
			})
		}
	})
}
