//go:build integration

package db_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
)

func TestGrantableIdentitiesPaginateActiveDirectoriesWithoutSizeCeiling(t *testing.T) {
	ctx := context.Background()
	p, err := db.NewPool(integrationDatabaseURL(t), config.DatabaseConfig{
		MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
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
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	ctx = db.WithTransaction(ctx, tx)
	prefix := uuid.NewString()
	if _, err := tx.Exec(ctx, `insert into izena.users
        (id, email, normalized_email, display_name, status, created_at, updated_at, identity_provider_kind)
        select md5($1 || ':' || n)::uuid, $1 || n || '@example.test', $1 || n || '@example.test',
            $1 || ' user ' || lpad(n::text, 4, '0'), 'active', now(), now(), 'local'
        from generate_series(1, 1002) n`, prefix); err != nil {
		t.Fatal(err)
	}
	sharedName := prefix + " shared"
	user, err := p.CreateUser(ctx, db.UserRecord{
		ID: uuid.New(), Email: "emailonly" + prefix + "@example.test", NormalizedEmail: "emailonly" + prefix + "@example.test",
		DisplayName: sharedName, Status: "active", IdentityProvider: "local", IdentityProviderKind: "local",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	group, err := p.CreateGroup(ctx, db.GroupRecord{ID: uuid.New(), Name: sharedName, Description: "groupneedle" + prefix, CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	account, err := p.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: uuid.New(), Name: sharedName, Description: "botneedle" + prefix, Status: "active", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateUser(ctx, db.UserRecord{
		ID: uuid.New(), Email: "disabled" + prefix + "@example.test", NormalizedEmail: "disabled" + prefix + "@example.test",
		DisplayName: prefix + " disabled", Status: "disabled", IdentityProvider: "local", IdentityProviderKind: "local",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: uuid.New(), Name: prefix + " disabled", Status: "disabled", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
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
		{search: "groupneedle" + prefix, id: group.ID},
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
		for _, search := range []string{"%", "_", `\`, "' OR true --"} {
			t.Run(search, func(t *testing.T) {
				name := prefix + " " + search
				for _, status := range []string{"active", "disabled"} {
					email := uuid.NewString() + "@example.test"
					if _, err := p.CreateUser(ctx, db.UserRecord{
						ID: uuid.New(), Email: email, NormalizedEmail: email, DisplayName: name,
						Status: status, IdentityProvider: "local", IdentityProviderKind: "local",
					}); err != nil {
						t.Fatal(err)
					}
					if _, err := p.CreateGroup(ctx, db.GroupRecord{ID: uuid.New(), Name: name + " " + status, CreatedAt: now, UpdatedAt: now}); err != nil {
						t.Fatal(err)
					}
					if _, err := p.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: uuid.New(), Name: name + " " + status, Status: status, CreatedAt: now, UpdatedAt: now}); err != nil {
						t.Fatal(err)
					}
				}
				users, total, err := p.ListUsers(ctx, search, "active", 1, 0)
				if err != nil || total != 1 || len(users) != 1 || users[0].DisplayName != name {
					t.Errorf("active users matching %q = %+v, total=%d, error=%v", search, users, total, err)
				}
				users, total, err = p.ListUsers(ctx, search, "", 1, 1)
				if err != nil || total != 2 || len(users) != 1 || users[0].DisplayName != name {
					t.Errorf("users matching %q at offset 1 = %+v, total=%d, error=%v", search, users, total, err)
				}
				groups, err := p.ListGroups(ctx, search, 1, 1)
				if err != nil || groups.Total != 2 || len(groups.Items) != 1 || !strings.HasPrefix(groups.Items[0].Name, name) {
					t.Errorf("groups matching %q at offset 1 = %+v, error=%v", search, groups, err)
				}
				accounts, total, err := p.ListGlobalServiceAccounts(ctx, search, 1, 1)
				if err != nil || total != 2 || len(accounts) != 1 || !strings.HasPrefix(accounts[0].Name, name) {
					t.Errorf("service accounts matching %q at offset 1 = %+v, total=%d, error=%v", search, accounts, total, err)
				}
				choices, total, err := p.ListGrantableIdentities(ctx, strings.ToUpper(search), "", 2, 1)
				if err != nil || total != 4 || len(choices) != 2 {
					t.Errorf("grantable identities matching %q at offset 1 = %+v, total=%d, error=%v", search, choices, total, err)
				}
				for _, choice := range choices {
					if !strings.HasPrefix(choice.Name, name) {
						t.Errorf("grantable identity matching %q = %+v, want a literal match", search, choice)
					}
				}
			})
		}
	})
}
