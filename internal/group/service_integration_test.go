//go:build integration

package group_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"

	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/identity"
)

type groupIntegrationActors []authz.Principal

func (actors groupIntegrationActors) AllowsBrowserPrincipal(_ context.Context, principal authz.Principal) bool {
	return slices.Contains(actors, principal)
}

func TestGroupLifecycleUsesDatabaseAndOpenFGA(t *testing.T) {
	ctx := t.Context()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	pool, err := db.NewPool(databaseURL, config.DatabaseConfig{MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute, StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	if err := pool.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory(pool, []string{"local"})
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

	adminID, memberID := uuid.New(), uuid.New()
	adminPrincipal := authz.User(adminID)
	requestAuthorizer, err := authz.NewRequestAuthorizer(authorization.ResourceRole, groupIntegrationActors{adminPrincipal, authz.User(memberID)}.AllowsBrowserPrincipal, pool.ActiveAPIToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	groupService, err := group.NewService(pool, authorization, requestAuthorizer, pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{adminID, memberID} {
		if _, err := pool.CreateUser(ctx, db.UserRecord{ID: id, Email: id.String() + "@example.test", NormalizedEmail: id.String() + "@example.test", DisplayName: "Group test user", IdentityProvider: "local", Status: "active"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.DeleteUser(context.Background(), id) })
	}
	if err := authorization.EnsureGlobalAdministrator(ctx, adminPrincipal); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = authorization.DeletePrincipalGrants(context.Background(), adminPrincipal)
	})
	environmentService, err := environment.NewEnvironmentService(pool, requestAuthorizer, authorization, pool)
	if err != nil {
		t.Fatal(err)
	}
	env, err := environmentService.Create(ctx, adminPrincipal, "Group lifecycle "+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	environmentID := env.ID
	t.Cleanup(func() { _ = environmentService.Delete(context.Background(), adminPrincipal, env.ID) })
	operators, err := groupService.Create(ctx, adminPrincipal, "Operators "+uuid.NewString(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = groupService.Delete(context.Background(), adminPrincipal, operators.ID) })
	if _, err := groupService.SetMembers(ctx, adminPrincipal, operators.ID, []uuid.UUID{memberID}); err != nil {
		t.Fatal(err)
	}
	t.Run("directory memberships affect only explicitly linked groups", func(t *testing.T) {
		const ldap, oidc = "ldap", "oidc"
		service, err := group.NewService(pool, authorization, requestAuthorizer, pool, ldap, oidc)
		if err != nil {
			t.Fatal(err)
		}
		claim := "dns-operators-" + uuid.NewString()
		create := func(provider string) group.Group {
			t.Helper()
			value, err := service.Create(ctx, adminPrincipal, provider+" "+claim, "", &group.DirectorySource{Provider: provider, Group: claim})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = service.Delete(ctx, adminPrincipal, value.ID) })
			return value
		}
		linked, other := create(ldap), create(oidc)
		userID := uuid.New()
		email := userID.String() + "@example.test"
		user, err := pool.CreateUser(ctx, db.UserRecord{ID: userID, Email: email, NormalizedEmail: email, DisplayName: "Directory member", IdentityProvider: ldap, Status: "active"})
		if err != nil {
			t.Fatal(err)
		}
		principal := authz.User(user.ID)
		t.Cleanup(func() {
			_ = authorization.DeletePrincipalGrants(ctx, principal)
			_ = pool.DeleteUser(ctx, user.ID)
		})
		if _, err := service.SetMembers(ctx, adminPrincipal, linked.ID, []uuid.UUID{user.ID}); !errors.Is(err, group.ErrDirectoryManaged) {
			t.Fatalf("manual directory membership = %v", err)
		}
		if _, err := service.SetMembers(ctx, adminPrincipal, operators.ID, []uuid.UUID{memberID, user.ID}); err != nil {
			t.Fatal(err)
		}
		if err := authorization.ChangeEnvironmentGrant(ctx, authz.Group(linked.ID), "", authz.RelationOperator, environmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
		for _, memberships := range [][]string{{claim, "unlinked"}, nil} {
			ids, err := pool.DirectoryGroupIDs(ctx, user.IdentityProvider, memberships)
			if err != nil || len(memberships) > 0 && !slices.Equal(ids, []uuid.UUID{linked.ID}) {
				t.Fatalf("expected only the explicitly linked LDAP group, got %v, %v", ids, err)
			}
			if err := pool.Lock(ctx, func(ctx context.Context) error {
				return authorization.ReplaceDirectoryGroupMemberships(ctx, user.ID, ids)
			}); err != nil {
				t.Fatal(err)
			}
			role, err := authorization.ResourceRole(ctx, principal, authz.Environment(environmentID), authz.RelationOperator)
			if err != nil || (role == authz.RelationOperator) != (len(memberships) > 0) {
				t.Fatalf("directory access did not follow sign-in memberships: %q, %v", role, err)
			}
			current, err := service.Get(ctx, adminPrincipal, linked.ID)
			if err != nil || slices.Contains(current.MemberIDs, user.ID) != (len(memberships) > 0) {
				t.Fatalf("directory members did not follow sign-in memberships: %v, %v", current.MemberIDs, err)
			}
		}
		if err := pool.Lock(ctx, func(ctx context.Context) error {
			if err := authorization.ReplaceDirectoryGroupMemberships(ctx, user.ID, []uuid.UUID{linked.ID}); err != nil {
				return err
			}
			ids, err := pool.DirectoryGroupsWithoutSources(ctx, []string{oidc})
			if err != nil || !slices.Contains(ids, linked.ID) || slices.Contains(ids, other.ID) || slices.Contains(ids, operators.ID) {
				t.Fatalf("disconnected source groups = %v, %v", ids, err)
			}
			return authorization.ClearDirectoryGroupMemberships(ctx, linked.ID)
		}); err != nil {
			t.Fatal(err)
		}
		grants, err := authorization.ReadEnvironmentGrants(ctx, environmentID, authz.Group(linked.ID))
		if err != nil || len(grants) != 1 || grants[0].Relation != authz.RelationOperator {
			t.Fatalf("disconnecting provider changed the group grant: %v, %v", grants, err)
		}
		if role, err := authorization.ResourceRole(ctx, principal, authz.Environment(environmentID), authz.RelationOperator); err != nil || role == authz.RelationOperator {
			t.Fatalf("disconnecting provider retained directory access: %q, %v", role, err)
		}
		group, err := service.Get(ctx, adminPrincipal, other.ID)
		if err != nil || len(group.MemberIDs) != 0 {
			t.Fatalf("directory membership crossed provider boundaries: %v, %v", group.MemberIDs, err)
		}
		group, err = service.Get(ctx, adminPrincipal, operators.ID)
		if err != nil || !slices.Contains(group.MemberIDs, user.ID) {
			t.Fatalf("directory sync changed manual memberships: %v, %v", group.MemberIDs, err)
		}
	})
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
		if _, err := groupService.ListMembers(ctx, authz.User(memberID), operators.ID); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("non-administrator ListMembers() = %v; want forbidden", err)
		}
		if _, err := groupService.SetMembers(ctx, adminPrincipal, operators.ID, []uuid.UUID{memberID}); err != nil {
			t.Fatal(err)
		}
	})
	if err := authorization.ChangeEnvironmentGrant(ctx, authz.Group(operators.ID), "", authz.RelationViewer, environmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Run("group edits retain disabled members but cannot add them", func(t *testing.T) {
		now := time.Now().UTC()
		if _, err := pool.SetUserStatus(ctx, memberID, "disabled", &now); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pool.SetUserStatus(ctx, memberID, "active", nil) })
		groupID := operators.ID
		if _, err := groupService.SetMembers(ctx, adminPrincipal, groupID, []uuid.UUID{memberID, adminID}); err != nil {
			t.Fatalf("retaining disabled group member: %v", err)
		}
		if err := authorization.ChangeEnvironmentGrant(ctx, authz.Group(groupID), "", authz.RelationOwner, environmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.ChangeEnvironmentGrant(ctx, authz.Group(groupID), authz.RelationOwner, "", environmentID, nil, nil)
		})
		if _, err := groupService.SetMembers(ctx, adminPrincipal, groupID, nil); err != nil {
			t.Fatalf("clearing a group with a direct owner in place: %v", err)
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
			service, err := group.NewService(store, authorization, requestAuthorizer, pool)
			if err != nil {
				t.Fatal(err)
			}
			created, err := service.Create(ctx, adminPrincipal, "cleanup-"+uuid.NewString(), "", nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = groupService.Delete(ctx, adminPrincipal, created.ID) })
			if _, err := service.SetMembers(ctx, adminPrincipal, created.ID, []uuid.UUID{memberID}); err != nil {
				t.Fatal(err)
			}
			principal := authz.Group(created.ID)
			if err := authorization.ChangeEnvironmentGrant(ctx, principal, "", authz.RelationViewer, environmentID, nil, nil); err != nil {
				t.Fatal(err)
			}
			if err := authorization.EnsureGlobalAdministrator(ctx, principal); err != nil {
				t.Fatal(err)
			}
			store.fail = true
			if err := service.Delete(ctx, adminPrincipal, created.ID); !errors.Is(err, errGroupDeletionInjected) {
				t.Fatalf("delete error = %v", err)
			}
			memberships, err := authorization.ReadEnvironmentGrants(ctx, environmentID, principal)
			if err != nil || len(memberships) != 0 {
				t.Fatalf("revoked grants restored: %+v, %v", memberships, err)
			}
			members, err := authorization.ListGroupMembers(ctx, created.ID)
			if err != nil || len(members) != 0 {
				t.Fatalf("removed members restored: %+v, %v", members, err)
			}
			role, err := authorization.ResourceRole(ctx, principal, authz.System(), authz.RelationAdmin)
			if err != nil || role != "" {
				t.Fatalf("revoked administrator restored: %q, %v", role, err)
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
