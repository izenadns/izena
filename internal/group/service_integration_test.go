//go:build integration

package group_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
)

func TestGroupLifecycleUsesPostgreSQLAndOpenFGA(t *testing.T) {
	ctx := t.Context()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("IZENA_TEST_DATABASE_URL is required")
	}
	pool, err := db.NewPool(databaseURL, config.DatabaseConfig{MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute, StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	if err := migrations.NewRunnerWithTimeout(pool, 20*time.Second).Run(ctx); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory(pool, []identity.Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	authorizationRuntime, err := authz.NewRuntime(pool, databaseURL, 20*time.Second, directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := authorizationRuntime.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authorizationRuntime.Close(context.Background()) })
	authorization, err := authorizationRuntime.Adapter()
	if err != nil {
		t.Fatal(err)
	}

	requestAuthorizer, err := authz.NewRequestAuthorizer(authorization, directory, pool.ActiveAPIToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	locker, err := locking.NewPostgresLocker(pool)
	if err != nil {
		t.Fatal(err)
	}
	groupService, err := group.NewService(pool, authorization, requestAuthorizer, locker)
	if err != nil {
		t.Fatal(err)
	}
	adminID, memberID := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{adminID, memberID} {
		if _, err := pool.CreateUser(ctx, db.UserRecord{ID: id, Email: id.String() + "@example.test", NormalizedEmail: id.String() + "@example.test", DisplayName: "Group test user", IdentityProvider: "local", IdentityProviderKind: "local", Status: "active"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.DeleteUser(context.Background(), id) })
	}
	adminPrincipal := authz.User(adminID.String())
	if err := authorization.Ensure(ctx, adminPrincipal, authz.RelationAdmin, authz.System("global")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = authorization.Delete(context.Background(), adminPrincipal, authz.RelationAdmin, authz.System("global"))
	})
	environmentService, err := environment.NewEnvironmentService(pool, requestAuthorizer, authorization, locker)
	if err != nil {
		t.Fatal(err)
	}
	env, err := environmentService.Create(ctx, adminPrincipal, "Group lifecycle "+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	environmentID := env.ID.String()
	t.Cleanup(func() { _ = environmentService.Delete(context.Background(), adminPrincipal, env.ID) })
	operators, err := groupService.Create(ctx, adminPrincipal, "Operators "+uuid.NewString(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = groupService.Delete(context.Background(), adminPrincipal, operators.ID) })
	if _, err := groupService.SetMembers(ctx, adminPrincipal, operators.ID, []uuid.UUID{memberID}); err != nil {
		t.Fatal(err)
	}
	t.Run("missing submitted users are invalid membership input", func(t *testing.T) {
		if _, err := groupService.SetMembers(ctx, adminPrincipal, operators.ID, []uuid.UUID{adminID, uuid.New()}); !errors.Is(err, group.ErrInvalid) {
			t.Fatalf("missing submitted user = %v, want invalid membership input", err)
		}
		current, err := groupService.Get(ctx, adminPrincipal, operators.ID)
		if err != nil || !slices.Equal(current.MemberIDs, []uuid.UUID{memberID}) {
			t.Fatalf("rejected membership changed the existing group: %+v, %v", current, err)
		}
		if _, err := groupService.SetMembers(ctx, adminPrincipal, uuid.New(), []uuid.UUID{memberID}); !errors.Is(err, group.ErrNotFound) {
			t.Fatalf("missing group = %v, want group not found", err)
		}
	})
	t.Run("membership responses are unique and consistent across operations", func(t *testing.T) {
		want := []uuid.UUID{memberID, adminID}
		if want[0].String() > want[1].String() {
			want[0], want[1] = want[1], want[0]
		}
		written, err := groupService.SetMembers(ctx, adminPrincipal, operators.ID, []uuid.UUID{memberID, adminID, memberID})
		if err != nil {
			t.Fatal(err)
		}
		read, err := groupService.Get(ctx, adminPrincipal, operators.ID)
		if err != nil {
			t.Fatal(err)
		}
		page, err := groupService.List(ctx, adminPrincipal, operators.Name, 100, 0)
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("List() = %+v, %v; want the edited group", page, err)
		}
		description := "Updated group description"
		updated, err := groupService.Update(ctx, adminPrincipal, operators.ID, nil, &description)
		if err != nil {
			t.Fatal(err)
		}
		for _, response := range []group.Group{written, read, page.Items[0], updated} {
			if !slices.Equal(response.MemberIDs, want) {
				t.Fatalf("member IDs = %v, want sorted unique %v", response.MemberIDs, want)
			}
		}
		members, err := groupService.ListMembers(ctx, adminPrincipal, operators.ID)
		if err != nil || len(members) != len(want) {
			t.Fatalf("ListMembers() = %+v, %v; want both members", members, err)
		}
		for index, member := range members {
			if member.ID != want[index] || member.DisplayName != "Group test user" {
				t.Fatalf("member = %+v; want the stored user profile for %v", member, want[index])
			}
		}
		if _, err := groupService.ListMembers(ctx, authz.User(memberID.String()), operators.ID); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("non-administrator ListMembers() = %v; want forbidden", err)
		}
		if _, err := groupService.SetMembers(ctx, adminPrincipal, operators.ID, []uuid.UUID{memberID}); err != nil {
			t.Fatal(err)
		}
	})
	if err := authorization.Ensure(ctx, authz.Group(operators.ID.String()), authz.RelationViewer, authz.Environment(environmentID)); err != nil {
		t.Fatal(err)
	}
	t.Run("group edits retain disabled members and protect the last active owner", func(t *testing.T) {
		now := time.Now().UTC()
		if _, err := pool.SetUserStatus(ctx, memberID, "disabled", &now); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pool.SetUserStatus(ctx, memberID, "active", nil) })
		groupID := operators.ID
		if _, err := groupService.SetMembers(ctx, adminPrincipal, groupID, []uuid.UUID{memberID, adminID}); err != nil {
			t.Fatalf("retaining disabled group member: %v", err)
		}
		if err := authorization.Ensure(ctx, authz.Group(groupID.String()), authz.RelationOwner, authz.Environment(environmentID)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.Delete(ctx, authz.Group(groupID.String()), authz.RelationOwner, authz.Environment(environmentID))
		})
		if err := authorization.Delete(ctx, adminPrincipal, authz.RelationOwner, authz.Environment(environmentID)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.Ensure(ctx, adminPrincipal, authz.RelationOwner, authz.Environment(environmentID))
		})
		if _, err := groupService.SetMembers(ctx, adminPrincipal, groupID, []uuid.UUID{memberID}); !errors.Is(err, authz.ErrLastOwner) {
			t.Fatalf("removing the last active owner while retaining disabled member: %v", err)
		}
		groupPrincipal := authz.Group(groupID.String())
		before, err := authorization.ReadPrincipalEnvironmentGrants(ctx, groupPrincipal, environmentID)
		if err != nil {
			t.Fatal(err)
		}
		if err := groupService.Delete(ctx, adminPrincipal, groupID); !errors.Is(err, authz.ErrLastOwner) {
			t.Fatalf("deleting the last owner group: %v", err)
		}
		groupGrants, err := authorization.ReadPrincipalEnvironmentGrants(ctx, groupPrincipal, environmentID)
		if err != nil || !reflect.DeepEqual(before, groupGrants) {
			t.Fatalf("rejected deletion changed group ownership: %+v, %v", groupGrants, err)
		}
		if err := authorization.Ensure(ctx, adminPrincipal, authz.RelationOwner, authz.Environment(environmentID)); err != nil {
			t.Fatal(err)
		}
		if _, err := groupService.SetMembers(ctx, adminPrincipal, groupID, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := groupService.SetMembers(ctx, adminPrincipal, groupID, []uuid.UUID{memberID}); !errors.Is(err, authz.ErrDisabledGroupMember) {
			t.Fatalf("adding a new disabled member: %v", err)
		}
		if _, err := pool.SetUserStatus(ctx, memberID, "active", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := groupService.SetMembers(ctx, adminPrincipal, groupID, []uuid.UUID{memberID}); err != nil {
			t.Fatal(err)
		}
	})
	for _, afterCommit := range []bool{false, true} {
		t.Run(fmt.Sprintf("group deletion failure after commit %t", afterCommit), func(t *testing.T) {
			store := &groupDeletionFailureStore{Pool: pool, afterCommit: afterCommit}
			service, err := group.NewService(store, authorization, requestAuthorizer, locker)
			if err != nil {
				t.Fatal(err)
			}
			created, err := service.Create(ctx, adminPrincipal, "cleanup-"+uuid.NewString(), "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = groupService.Delete(ctx, adminPrincipal, created.ID) })
			if _, err := service.SetMembers(ctx, adminPrincipal, created.ID, []uuid.UUID{memberID}); err != nil {
				t.Fatal(err)
			}
			principal := authz.Group(created.ID.String())
			if err := authorization.Ensure(ctx, principal, authz.RelationViewer, authz.Environment(environmentID)); err != nil {
				t.Fatal(err)
			}
			if err := authorization.Ensure(ctx, principal, authz.RelationAdmin, authz.System("global")); err != nil {
				t.Fatal(err)
			}
			store.fail = true
			if err := service.Delete(ctx, adminPrincipal, created.ID); !errors.Is(err, errGroupDeletionInjected) {
				t.Fatalf("delete error = %v", err)
			}
			memberships, err := authorization.ReadPrincipalEnvironmentGrants(ctx, principal, environmentID)
			if err != nil || len(memberships) != 0 {
				t.Fatalf("revoked grants restored: %+v, %v", memberships, err)
			}
			members, err := authorization.ListGroupMembers(ctx, created.ID.String())
			if err != nil || len(members) != 0 {
				t.Fatalf("removed members restored: %+v, %v", members, err)
			}
			admin, err := authorization.Check(ctx, principal, authz.RelationAdmin, authz.System("global"))
			if err != nil || admin {
				t.Fatalf("revoked administrator restored: %t, %v", admin, err)
			}
			_, err = pool.GroupByID(ctx, created.ID)
			if afterCommit {
				if !errors.Is(err, db.ErrGroupNotFound) {
					t.Fatalf("deleted group was recreated: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if err := service.Delete(ctx, adminPrincipal, created.ID); err != nil {
					t.Fatalf("retry: %v", err)
				}
				if _, err := pool.GroupByID(ctx, created.ID); !errors.Is(err, db.ErrGroupNotFound) {
					t.Fatalf("retry retained group: %v", err)
				}
			}
		})
	}

}

var errGroupDeletionInjected = errors.New("injected group deletion failure")

type groupDeletionFailureStore struct {
	*db.Pool
	fail        bool
	afterCommit bool
}

func (s *groupDeletionFailureStore) DeleteGroup(ctx context.Context, id uuid.UUID) error {
	if !s.fail {
		return s.Pool.DeleteGroup(ctx, id)
	}
	s.fail = false
	if s.afterCommit {
		if err := s.Pool.DeleteGroup(ctx, id); err != nil {
			return err
		}
	}
	return errGroupDeletionInjected
}
