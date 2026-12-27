package authz

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestModelGrantsGlobalAdministratorsResourceAccess(t *testing.T) {
	environmentID := uuid.New()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := context.Background()
	admin, member, machine := User(testID("global-admin")), User(testID("group-admin")), ServiceAccount(testID("machine-admin"))
	if err := adapter.EnsureGlobalAdministrator(ctx, admin); err != nil {
		t.Fatal(err)
	}
	group := Group(uuid.New())
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(member)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, group); err != nil {
		t.Fatal(err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, machine); err != nil {
		t.Fatal(err)
	}
	for _, principal := range []Principal{admin, member, machine} {
		for _, resource := range []Resource{Environment(environmentID), Parent(environmentID, testParent(testID("primary")))} {
			for _, relation := range membershipRelations {
				role, err := adapter.ResourceRole(ctx, principal, resource, relation)
				if err != nil || role != relation {
					t.Fatalf("model denied global administrator %s %s on %s: %v", principal.ID, relation, resource.EnvironmentID, err)
				}
			}
		}
		for _, relation := range membershipRelations {
			role, err := adapter.ResourceRole(ctx, principal, Item(environmentID, ResourceTarget{Parent: testParent(testID("primary")), ItemID: "item/example"}), relation)
			if err != nil || role != relation {
				t.Fatalf("model denied global administrator %s item role %s: %v", principal.ID, relation, err)
			}
		}
	}
	role, err := adapter.ResourceRole(ctx, User(testID("unprivileged")), Environment(environmentID), RelationViewer)
	if err != nil || role != "" {
		t.Fatalf("unprivileged role = %q, %v", role, err)
	}
}

func TestEnvironmentDiscoveryUsesModelAndCredentialScope(t *testing.T) {
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	user, group := User(testID("catalog-reader")), Group(uuid.New())
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(user)); err != nil {
		t.Fatal(err)
	}
	catalog := make([]uuid.UUID, 1001)
	for i := range catalog {
		catalog[i] = uuid.New()
		if err := adapter.ChangeEnvironmentGrant(ctx, group, "", RelationViewer, catalog[i], nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	paths, err := adapter.ListEnvironmentPaths(ctx, user, uuid.Nil)
	if err != nil || len(paths) != 1001 {
		t.Fatalf("inherited discovery = %d environments, %v; want all 1001", len(paths), err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, nil); err != nil {
		t.Fatal(err)
	}
	paths, err = adapter.ListEnvironmentPaths(ctx, user, uuid.Nil)
	if err != nil || paths == nil || len(paths) != 0 {
		t.Fatalf("revoked membership still discovers environments: %v, %v", paths, err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, user); err != nil {
		t.Fatal(err)
	}
	paths, err = adapter.ListEnvironmentPaths(ctx, user, uuid.Nil)
	if err != nil || paths != nil {
		t.Fatalf("global discovery = %v, %v; want unrestricted", paths, err)
	}
	credential := user
	credential.CredentialID = uuid.New()
	item := Item(catalog[1], ResourceTarget{Parent: testParent(uuid.New()), ItemID: "selected/item"})
	grants := []db.CredentialGrant{
		testCredentialGrant(catalog[0], uuid.Nil, "", RelationViewer),
		testCredentialGrant(item.EnvironmentID, item.Parent.ID, item.ItemID, RelationViewer),
	}
	paths, err = adapter.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, grants), credential, uuid.Nil)
	if err != nil || len(paths) != 2 || paths[Environment(catalog[0])] != RelationViewer || paths[item] != RelationViewer {
		t.Fatalf("credential catalog = %+v, %v; want one environment and one item", paths, err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, User(testID("remaining-admin"))); err != nil {
		t.Fatal(err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, user); err != nil {
		t.Fatal(err)
	}
	if paths, err := adapter.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, grants), credential, uuid.Nil); err != nil || paths == nil || len(paths) != 0 {
		t.Fatalf("revoked administrator still discovers environments: %v, %v", paths, err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(user)); err != nil {
		t.Fatal(err)
	}
	grants = grants[:1]
	for index := range maxCredentialGrants - 1 {
		grants = append(grants, testCredentialGrant(catalog[index+1], uuid.Nil, "", RelationAdmin))
	}
	paths, err = adapter.ListEnvironmentPaths(admitTestCredential(t, ctx, credential, grants), credential, uuid.Nil)
	if err != nil || len(paths) != maxCredentialGrants || paths[Environment(catalog[99])] != RelationViewer || paths[Environment(catalog[100])] != "" {
		t.Fatalf("fully scoped group discovery returned %d environments and %v", len(paths), err)
	}
}
