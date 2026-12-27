//go:build integration

package group_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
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
	databaseURL, engine := db.TestDatabase(t)
	pool := dbtest.Open(t, databaseURL, 4)
	directory, err := identity.NewDirectory(pool, []string{"local", "ldap", "oidc"})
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
	accessService, err := access.NewService(requestAuthorizer, authorization, pool, pool, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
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
	t.Run("a waiting mutation loses authority when its group membership is removed", func(t *testing.T) {
		replica := pool
		if engine == connection.PostgreSQL {
			replica = dbtest.Open(t, databaseURL, 4)
		}
		target, err := groupService.Create(ctx, adminPrincipal, "Second group", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = groupService.Delete(ctx, adminPrincipal, target.ID) })
		groupPrincipal, member := authz.Group(operators.ID), authz.User(memberID)
		if err := accessService.SetGlobalAdministrator(ctx, adminPrincipal, groupPrincipal, true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = accessService.SetGlobalAdministrator(ctx, adminPrincipal, groupPrincipal, false)
			_, _ = groupService.SetMembers(ctx, adminPrincipal, operators.ID, []uuid.UUID{memberID})
		})
		if err := accessService.SetGlobalAdministrator(ctx, member, adminPrincipal, false); !errors.Is(err, authz.ErrLastGlobalAdmin) {
			t.Fatal("group administrator could remove the sole direct administrator", err)
		}
		waiting := make(chan struct{})
		service, err := group.NewService(replica, authorization, requestAuthorizer, waitingGroupLocker{replica, waiting})
		if err != nil {
			t.Fatal(err)
		}
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result := make(chan error, 1)
		err = pool.Lock(attempt, func(locked context.Context) error {
			go func() {
				_, err := service.SetMembers(attempt, member, target.ID, []uuid.UUID{memberID})
				result <- err
			}()
			select {
			case <-waiting:
			case <-attempt.Done():
				return attempt.Err()
			}
			_, err := groupService.SetMembers(locked, adminPrincipal, operators.ID, nil)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, authz.ErrForbidden) {
			t.Fatal("stale administrator was not rejected under the lock", err)
		}
		current, err := groupService.Get(ctx, adminPrincipal, target.ID)
		if err != nil || len(current.MemberIDs) != 0 {
			t.Fatal("a stale administrator changed group membership", err)
		}
	})
	t.Run("directory memberships affect only explicitly linked groups", func(t *testing.T) {
		const ldap, oidc = "ldap", "oidc"
		service, err := group.NewService(pool, authorization, requestAuthorizer, pool, ldap, oidc)
		if err != nil {
			t.Fatal(err)
		}
		claim := "operators-" + uuid.NewString()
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
		if _, err := service.Create(ctx, adminPrincipal, "Same source", "", &group.DirectorySource{Provider: ldap, Group: claim}); !errors.Is(err, group.ErrConflict) {
			t.Fatal("duplicate directory mapping was accepted", err)
		}
		page, err := service.List(ctx, adminPrincipal, claim, 1, 0)
		if err != nil || page.Total != 2 || len(page.Items) != 1 || !slices.Equal(page.DirectoryProviders, []string{ldap, oidc}) {
			t.Fatal("directory group page missing provider or pagination metadata", page, err)
		}
		// An external subject sharing the local administrator's ID and email
		// must gain access only through the mapped group.
		project := func(provider string) db.UserRecord {
			t.Helper()
			var user db.UserRecord
			err := pool.Lock(ctx, func(ctx context.Context) error {
				var err error
				user, err = directory.ResolveIdentity(ctx, claims.Identity{
					Issuer: "https://app.example.test/auth", Provider: provider, AccountID: adminID.String(),
					Email: adminID.String() + "@example.test", EmailVerified: true, DisplayName: "Directory member",
				})
				return err
			})
			if err != nil || user.ID == adminID {
				t.Fatalf("project %s user: %v, %v", provider, user.ID, err)
			}
			t.Cleanup(func() {
				_ = authorization.DeletePrincipalGrants(ctx, authz.User(user.ID))
				_ = pool.DeleteUser(ctx, user.ID)
			})
			return user
		}
		syncGroups := func(user db.UserRecord, names ...string) {
			t.Helper()
			if err := pool.Lock(ctx, func(ctx context.Context) error {
				ids, err := pool.DirectoryGroupIDs(ctx, user.IdentityProvider, names)
				if err != nil {
					return err
				}
				return authorization.ReplaceDirectoryGroupMemberships(ctx, user.ID, ids)
			}); err != nil {
				t.Fatal(err)
			}
		}
		user, otherUser := project(ldap), project(oidc)
		principal := authz.User(user.ID)
		if role, err := authorization.ResourceRole(ctx, principal, authz.System(), authz.RelationAdmin); err != nil || role != "" {
			t.Fatalf("first login inherited administrator access: %q, %v", role, err)
		}
		if _, err := service.SetMembers(ctx, adminPrincipal, linked.ID, []uuid.UUID{user.ID}); !errors.Is(err, group.ErrDirectoryManaged) {
			t.Fatalf("manual directory membership = %v", err)
		}
		if _, err := service.SetMembers(ctx, adminPrincipal, operators.ID, []uuid.UUID{memberID, user.ID}); err != nil {
			t.Fatal(err)
		}
		if err := authorization.ChangeEnvironmentGrant(ctx, authz.Group(linked.ID), "", authz.RelationOperator, environmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
		// Global administrators inherit environment access. Check the operator
		// grant on its own before enabling administration through the same group.
		for _, asserted := range [][]string{{claim}, nil} {
			matches := slices.Contains(asserted, claim)
			syncGroups(user, asserted...)
			role, err := authorization.ResourceRole(ctx, principal, authz.Environment(environmentID), authz.RelationOperator)
			if err != nil || (role == authz.RelationOperator) != matches {
				t.Fatalf("directory access did not follow sign-in memberships: %q, %v", role, err)
			}
		}
		if err := accessService.SetGlobalAdministrator(ctx, adminPrincipal, authz.Group(linked.ID), true); err != nil {
			t.Fatal(err)
		}
		syncGroups(otherUser, claim)
		for _, asserted := range [][]string{{claim, "unlinked"}, nil, {claim + " "}, {claim}} {
			matches := slices.Contains(asserted, claim)
			syncGroups(user, asserted...)
			role, err := authorization.ResourceRole(ctx, principal, authz.System(), authz.RelationAdmin)
			if err != nil || (role == authz.RelationAdmin) != matches {
				t.Fatalf("directory administrator access did not follow sign-in memberships: %q, %v", role, err)
			}
			current, err := service.Get(ctx, adminPrincipal, linked.ID)
			if err != nil || slices.Contains(current.MemberIDs, user.ID) != matches {
				t.Fatalf("directory members did not follow sign-in memberships: %v, %v", current.MemberIDs, err)
			}
		}
		if err := pool.Lock(ctx, func(ctx context.Context) error {
			ids, err := pool.DirectoryGroupsWithoutSources(ctx, []string{oidc})
			if err != nil || !slices.Contains(ids, linked.ID) || slices.Contains(ids, other.ID) || slices.Contains(ids, operators.ID) {
				t.Fatalf("disconnected source groups = %v, %v", ids, err)
			}
			return authorization.ClearDirectoryGroupMemberships(ctx, linked.ID)
		}); err != nil {
			t.Fatal(err)
		}
		admins, err := accessService.ListGlobalAdministrators(ctx, adminPrincipal)
		if err != nil || len(admins) != 2 || admins[0].Kind != "group" || admins[0].ID != linked.ID || admins[0].Name != linked.Name {
			t.Fatalf("disconnecting provider changed the administrator grant: %v, %v", admins, err)
		}
		if role, err := authorization.ResourceRole(ctx, principal, authz.System(), authz.RelationAdmin); err != nil || role != "" {
			t.Fatalf("disconnecting provider retained directory administration: %q, %v", role, err)
		}
		grants, err := authorization.ReadEnvironmentGrants(ctx, environmentID, authz.Group(linked.ID))
		if err != nil || len(grants) != 1 || grants[0].Relation != authz.RelationOperator {
			t.Fatalf("disconnecting provider changed the group grant: %v, %v", grants, err)
		}
		if role, err := authorization.ResourceRole(ctx, principal, authz.Environment(environmentID), authz.RelationOperator); err != nil || role == authz.RelationOperator {
			t.Fatalf("disconnecting provider retained directory access: %q, %v", role, err)
		}
		group, err := service.Get(ctx, adminPrincipal, other.ID)
		if err != nil || !slices.Equal(group.MemberIDs, []uuid.UUID{otherUser.ID}) {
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
			admins, err := authorization.ListGlobalAdministrators(ctx)
			if err != nil || slices.Contains(admins, principal) || !slices.Contains(admins, adminPrincipal) {
				t.Fatalf("unexpected administrator grants after deletion: %v, %v", admins, err)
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

type waitingGroupLocker struct {
	pool    *db.Pool
	waiting chan struct{}
}

func (l waitingGroupLocker) Lock(ctx context.Context, run func(context.Context) error) error {
	close(l.waiting)
	return l.pool.Lock(ctx, run)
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
