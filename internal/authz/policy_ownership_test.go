package authz

import (
	"context"
	"fmt"
	"testing"

	openfgaserver "github.com/openfga/openfga/pkg/server"
)

func TestModelGrantsGlobalAdministratorsResourceAccess(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	useTestServerParents(adapter)["primary"] = "production"
	admin, member, machine := User("global-admin"), User("group-admin"), ServiceAccount("machine-admin")
	if err := adapter.EnsureGlobalAdministrator(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, "admins", activeGroupMembers(member)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, Group("admins")); err != nil {
		t.Fatal(err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, machine); err != nil {
		t.Fatal(err)
	}
	for _, principal := range []Principal{admin, member, machine} {
		for _, resource := range []Resource{Environment("production"), Server("primary")} {
			for _, relation := range membershipRelations {
				allowed, err := adapter.Check(ctx, principal, relation, resource)
				if err != nil || !allowed {
					t.Fatalf("model denied global administrator %s %s on %s: %v", principal.ID, relation, resource.ID, err)
				}
			}
		}
		for _, relation := range membershipRelations {
			allowed, err := adapter.CheckZone(ctx, principal, relation, "production", ZoneTarget{ServerID: "primary", ZoneID: "example.org."})
			if err != nil || !allowed {
				t.Fatalf("model denied global administrator %s zone role %s: %v", principal.ID, relation, err)
			}
		}
	}
	allowed, err := adapter.Check(ctx, User("unprivileged"), RelationViewer, Environment("production"))
	if err != nil || allowed {
		t.Fatalf("unprivileged access = %t, %v", allowed, err)
	}
}

func TestEnvironmentRolesUsesLiveModelDecisionsAcrossBatches(t *testing.T) {
	adapter, cleanup := newTestAdapter(t, activeTestPrincipals{})
	defer cleanup()
	ctx := context.Background()
	user, group := User("member"), Group("operators")
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(user)); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 30)
	for index := range ids {
		ids[index] = fmt.Sprintf("environment-%d", index)
		if err := adapter.Ensure(ctx, group, RelationOperator, Environment(ids[index])); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.Ensure(ctx, user, RelationViewer, Environment(ids[0])); err != nil {
		t.Fatal(err)
	}
	roles, err := adapter.EnvironmentRoles(ctx, user, ids)
	if err != nil || len(roles) != len(ids) {
		t.Fatalf("roles = %v, %v", roles, err)
	}
	for _, role := range roles {
		if role != RelationOperator {
			t.Fatalf("engine role = %s, want operator", role)
		}
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, nil); err != nil {
		t.Fatal(err)
	}
	roles, err = adapter.EnvironmentRoles(ctx, user, ids)
	if err != nil || len(roles) != 1 || roles[ids[0]] != RelationViewer {
		t.Fatalf("roles after group removal = %v, %v", roles, err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, user); err != nil {
		t.Fatal(err)
	}
	roles, err = adapter.EnvironmentRoles(ctx, user, ids)
	if err != nil || len(roles) != len(ids) {
		t.Fatalf("global roles = %v, %v", roles, err)
	}
	for _, role := range roles {
		if role != RelationOwner {
			t.Fatalf("engine global role = %s, want owner", role)
		}
	}
}

func TestEnvironmentRolesDoesNotCheckWholeEnvironmentsForChildScopes(t *testing.T) {
	adapter, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	recorder := &credentialBatchRecorder{Server: adapter.server.(*openfgaserver.Server)}
	adapter.server = recorder
	credential := User("reader")
	credential.CredentialID = "credential"
	credentialScopes := map[string][]CredentialGrant{credential.CredentialID: {
		{EnvironmentID: "production", ServerID: "primary", Role: RelationViewer},
		{EnvironmentID: "staging", ServerID: "secondary", ZoneID: "selected.example.", Role: RelationOperator},
	}}
	roles, err := adapter.EnvironmentRoles(admitTestCredential(t, t.Context(), credentialScopes, credential), credential, []string{"production", "staging"})
	if err != nil || len(roles) != 0 {
		t.Fatalf("child-scoped credential required an environment role check: %v, %v", roles, err)
	}
	if len(recorder.sizes) != 0 {
		t.Fatalf("child-scoped credential triggered %d environment role batches", len(recorder.sizes))
	}
}

func TestEnvironmentDiscoveryUsesModelAndCredentialScope(t *testing.T) {
	adapter, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	ctx := t.Context()
	parents := useTestServerParents(adapter)
	user, group := User("catalog-reader"), Group("catalog-readers")
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, activeGroupMembers(user)); err != nil {
		t.Fatal(err)
	}
	for i := range 1001 {
		if err := adapter.Ensure(ctx, group, RelationViewer, Environment(fmt.Sprintf("catalog-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := adapter.VisibleEnvironmentIDs(ctx, user)
	if err != nil || len(ids) != 1001 {
		t.Fatalf("inherited discovery = %d environments, %v; want all 1001", len(ids), err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, nil); err != nil {
		t.Fatal(err)
	}
	ids, err = adapter.VisibleEnvironmentIDs(ctx, user)
	if err != nil || ids == nil || len(ids) != 0 {
		t.Fatalf("revoked membership still discovers environments: %v, %v", ids, err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, user); err != nil {
		t.Fatal(err)
	}
	ids, err = adapter.VisibleEnvironmentIDs(ctx, user)
	if err != nil || ids != nil {
		t.Fatalf("global discovery = %v, %v; want unrestricted", ids, err)
	}
	credential := user
	credential.CredentialID = "catalog-token"
	grants := []CredentialGrant{{EnvironmentID: "catalog-0", Role: RelationViewer}}
	credentialScopes := map[string][]CredentialGrant{credential.CredentialID: grants}
	ids, err = adapter.VisibleEnvironmentIDs(admitTestCredential(t, ctx, credentialScopes, credential), credential)
	if err != nil || len(ids) != 1 || ids[0] != "catalog-0" {
		t.Fatalf("environment-scoped credential = %v, %v", ids, err)
	}
	parents["primary"] = "catalog-1"
	credentialScopes[credential.CredentialID] = append(grants, CredentialGrant{EnvironmentID: "catalog-1", ServerID: "primary", ZoneID: "selected.example.", Role: RelationViewer})
	ids, err = adapter.VisibleEnvironmentIDs(admitTestCredential(t, ctx, credentialScopes, credential), credential)
	if err != nil || len(ids) != 2 {
		t.Fatalf("combined environment and zone scopes = %v, %v", ids, err)
	}
	delete(parents, "primary")
	ids, err = adapter.VisibleEnvironmentIDs(admitTestCredential(t, ctx, credentialScopes, credential), credential)
	if err != nil || len(ids) != 1 || ids[0] != "catalog-0" {
		t.Fatalf("detached scoped ancestor remained discoverable: %v, %v", ids, err)
	}
}
