package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	openfgaserver "github.com/openfga/openfga/pkg/server"
)

func TestValidateCredentialGrantsChecksLiveRolesAndServerBindings(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	ctx := t.Context()
	ownerID := uuid.New()
	owner := User(ownerID.String())
	environmentID, serverID := uuid.NewString(), uuid.NewString()
	first := ZoneTarget{ServerID: serverID, ZoneID: "one.example."}
	second := ZoneTarget{ServerID: serverID, ZoneID: "two.example."}
	if err := a.EnsureEnvironmentGrant(ctx, owner, RelationOperator, environmentID, []ZoneTarget{first, second}); err != nil {
		t.Fatal(err)
	}
	reads := 0
	parent := environmentID
	a.serverEnvironment = func(ctx context.Context, id string) (string, error) {
		reads++
		if id != serverID {
			t.Fatalf("unexpected server lookup %q", id)
		}
		return parent, ctx.Err()
	}
	grants := []CredentialGrant{
		{EnvironmentID: environmentID, ServerID: serverID, ZoneID: first.ZoneID, Role: RelationViewer},
		{EnvironmentID: environmentID, ServerID: serverID, ZoneID: second.ZoneID, Role: RelationOperator},
	}
	if err := a.ValidateCredentialGrants(ctx, ownerID, grants); err != nil || reads != 1 {
		t.Fatalf("matching grants = %v with %d parent reads, want success and one read", err, reads)
	}
	if err := a.DeleteEnvironmentGrant(ctx, owner, RelationOperator, environmentID, []ZoneTarget{second}); err != nil {
		t.Fatal(err)
	}
	if err := a.ValidateCredentialGrants(ctx, ownerID, grants); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked zone allowed a new credential ceiling: %v", err)
	}
	for _, zone := range []string{" ", strings.Repeat("x", 256), "zone\nexample."} {
		invalid := CredentialGrant{EnvironmentID: environmentID, ServerID: serverID, ZoneID: zone, Role: RelationViewer}
		if err := a.ValidateCredentialGrants(ctx, ownerID, []CredentialGrant{invalid}); !errors.Is(err, ErrInvalidCredentialGrant) {
			t.Fatalf("invalid zone error = %v", err)
		}
	}
	parent = uuid.NewString()
	if err := a.ValidateCredentialGrants(ctx, ownerID, grants); !errors.Is(err, ErrInvalidCredentialGrant) {
		t.Fatalf("rebound server allowed the old scope: %v", err)
	}

	t.Run("validates distinct checks across batches", func(t *testing.T) {
		if err := a.Ensure(ctx, owner, RelationOperator, Environment(environmentID)); err != nil {
			t.Fatal(err)
		}
		parents := useTestServerParents(a)
		otherServer := uuid.NewString()
		parents[serverID], parents[otherServer] = environmentID, environmentID
		recorder := &credentialBatchRecorder{Server: a.server.(*openfgaserver.Server)}
		a.server = recorder
		proposed := []CredentialGrant{
			{EnvironmentID: environmentID, ServerID: serverID, Role: RelationViewer},
			{EnvironmentID: environmentID, ServerID: otherServer, Role: RelationViewer},
		}
		for i := range 98 {
			proposed = append(proposed, CredentialGrant{
				EnvironmentID: environmentID, ServerID: serverID, ZoneID: fmt.Sprintf("batch-%d.example.", i), Role: RelationViewer,
			})
		}
		if err := a.ValidateCredentialGrants(ctx, ownerID, proposed); err != nil {
			t.Fatalf("valid scopes across batches were rejected: %v", err)
		}
		if !slices.Equal(recorder.sizes, []int{50, 49}) {
			t.Fatalf("OpenFGA batch sizes = %v, want 99 distinct checks", recorder.sizes)
		}
		recorder.sizes = nil
		delete(parents, otherServer)
		if err := a.ValidateCredentialGrants(ctx, ownerID, proposed); !errors.Is(err, ErrInvalidCredentialGrant) || len(recorder.sizes) != 0 {
			t.Fatalf("unbound server scope = %v with batches %v, want rejection before policy checks", err, recorder.sizes)
		}
	})
}

type credentialBatchRecorder struct {
	*openfgaserver.Server
	sizes []int
}

func (r *credentialBatchRecorder) BatchCheck(ctx context.Context, request *openfgav1.BatchCheckRequest) (*openfgav1.BatchCheckResponse, error) {
	r.sizes = append(r.sizes, len(request.GetChecks()))
	return r.Server.BatchCheck(ctx, request)
}

func admitTestCredential(t *testing.T, ctx context.Context, grants map[string][]CredentialGrant, principal Principal) context.Context {
	t.Helper()
	if principal.CredentialID == "" {
		return ctx
	}
	scope, exists := grants[principal.CredentialID]
	if !exists {
		t.Fatalf("missing scope for %s", principal.CredentialID)
	}
	return context.WithValue(ctx, credentialScopeKey{}, admittedCredential{principal: principal, grants: scope})
}

func TestPersonalCredentialCeilingIntersectsCurrentOwnerAccess(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	defer close()
	ctx := t.Context()
	parents := useTestServerParents(a)
	credentialScopes := make(map[string][]CredentialGrant)
	owner := User("owner")
	if err := a.ReplaceGroupMembers(ctx, "owners", activeGroupMembers(owner)); err != nil {
		t.Fatal(err)
	}
	if err := a.Ensure(ctx, Group("owners"), RelationOwner, Environment("production")); err != nil {
		t.Fatal(err)
	}
	parents["primary"] = "production"
	viewer := owner
	viewer.CredentialID = "viewer-credential"
	zoneAdmin := owner
	zoneAdmin.CredentialID = "zone-admin-credential"
	serverAdmin := owner
	serverAdmin.CredentialID = "server-admin-credential"
	grants := []CredentialGrant{{EnvironmentID: "production", Role: RelationViewer}}
	credentialScopes[viewer.CredentialID] = grants
	target := ZoneTarget{ServerID: "primary", ZoneID: "opaque/example."}
	credentialScopes[zoneAdmin.CredentialID] = []CredentialGrant{{EnvironmentID: "production", Role: RelationAdmin, ServerID: target.ServerID, ZoneID: target.ZoneID}}
	credentialScopes[serverAdmin.CredentialID] = []CredentialGrant{{EnvironmentID: "production", Role: RelationOperator, ServerID: target.ServerID}}
	for _, test := range []struct {
		principal Principal
		relation  Relation
		resource  Resource
		want      bool
	}{
		{viewer, RelationViewer, Environment("production"), true},
		{viewer, RelationOperator, Environment("production"), false},
		{viewer, RelationViewer, Server("primary"), true},
		{zoneAdmin, RelationViewer, Environment("production"), false},
		{viewer, RelationAdmin, System("global"), false},
		{serverAdmin, RelationOperator, Server("primary"), true},
		{serverAdmin, RelationAdmin, Server("primary"), false},
		{serverAdmin, RelationOperator, Server("secondary"), false},
	} {
		allowed, err := a.Check(admitTestCredential(t, ctx, credentialScopes, test.principal), test.principal, test.relation, test.resource)
		if err != nil || allowed != test.want {
			t.Fatalf("credential %s relation %s on %s = %t, %v", test.principal.CredentialID, test.relation, test.resource.ID, allowed, err)
		}
	}
	for _, test := range []struct {
		principal Principal
		relation  Relation
		target    ZoneTarget
		want      bool
	}{
		{zoneAdmin, RelationAdmin, target, true},
		{zoneAdmin, RelationAdmin, ZoneTarget{ServerID: "secondary", ZoneID: target.ZoneID}, false},
		{viewer, RelationAdmin, target, false},
		{serverAdmin, RelationOperator, target, true},
		{serverAdmin, RelationOperator, ZoneTarget{ServerID: "secondary", ZoneID: target.ZoneID}, false},
	} {
		allowed, err := a.CheckZone(admitTestCredential(t, ctx, credentialScopes, test.principal), test.principal, test.relation, "production", test.target)
		if err != nil || allowed != test.want {
			t.Fatalf("credential %s on zone server %s = %t, %v", test.principal.CredentialID, test.target.ServerID, allowed, err)
		}
	}
	roles, err := a.EnvironmentRoles(admitTestCredential(t, ctx, credentialScopes, viewer), viewer, []string{"production"})
	if err != nil || roles["production"] != RelationViewer {
		t.Fatalf("credential effective roles = %v, %v", roles, err)
	}
	if err := a.Ensure(ctx, User("backup-owner"), RelationOwner, Environment("production")); err != nil {
		t.Fatal(err)
	}
	if err := a.ReplaceGroupMembers(ctx, "owners", nil); err != nil {
		t.Fatal(err)
	}
	allowed, err := a.Check(admitTestCredential(t, ctx, credentialScopes, viewer), viewer, RelationViewer, Environment("production"))
	if err != nil || allowed {
		t.Fatalf("credential survived owner group removal: %t, %v", allowed, err)
	}
	allowed, err = a.CheckZone(admitTestCredential(t, ctx, credentialScopes, zoneAdmin), zoneAdmin, RelationAdmin, "production", target)
	if err != nil || allowed {
		t.Fatalf("zone credential survived owner group removal: %t, %v", allowed, err)
	}
}

func TestPersonalCredentialCanInheritAllCurrentOwnerPermissions(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	defer close()
	ctx := t.Context()
	parents := useTestServerParents(a)
	credentialScopes := make(map[string][]CredentialGrant)
	owner := User("owner")
	other := User("other")
	environment := Environment("production")
	if err := a.Ensure(ctx, owner, RelationOperator, environment); err != nil {
		t.Fatal(err)
	}
	parents["primary"] = environment.ID
	credential := owner
	credential.CredentialID = "unrestricted-credential"
	credentialScopes[credential.CredentialID] = nil
	zone := ZoneTarget{ServerID: "primary", ZoneID: "example.test."}
	if err := a.EnsureEnvironmentGrant(ctx, owner, RelationAdmin, environment.ID, []ZoneTarget{zone}); err != nil {
		t.Fatal(err)
	}
	if err := a.Ensure(ctx, owner, RelationViewer, Environment("staging")); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		principal Principal
		relation  Relation
		resource  Resource
		want      bool
	}{
		{credential, RelationOperator, environment, true},
		{credential, RelationViewer, environment, true},
		{credential, RelationAdmin, environment, false},
		{credential, RelationViewer, Environment("staging"), true},
		{other, RelationViewer, environment, false},
		{credential, RelationAdmin, System("global"), false},
	} {
		allowed, err := a.Check(admitTestCredential(t, ctx, credentialScopes, test.principal), test.principal, test.relation, test.resource)
		if err != nil || allowed != test.want {
			t.Fatalf("credential permission %s on %s = %t, %v; want %t", test.relation, test.resource.ID, allowed, err, test.want)
		}
	}
	allowed, err := a.CheckZone(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationAdmin, environment.ID, zone)
	if err != nil || !allowed {
		t.Fatalf("credential did not inherit current zone access: %t, %v", allowed, err)
	}
	credentialScopes[credential.CredentialID] = []CredentialGrant{
		{EnvironmentID: environment.ID, ServerID: zone.ServerID, ZoneID: zone.ZoneID, Role: RelationAdmin},
	}
	if err := deleteTestZoneGrants(ctx, a, environment.ID, zone); err != nil {
		t.Fatal(err)
	}
	allowed, err = a.CheckZone(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationAdmin, environment.ID, zone)
	if err != nil || allowed {
		t.Fatalf("credential retained removed zone access: %t, %v", allowed, err)
	}
	if err := a.EnsureEnvironmentGrant(ctx, owner, RelationViewer, environment.ID, []ZoneTarget{zone}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := a.CheckZone(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationViewer, environment.ID, zone); err != nil || !allowed {
		t.Fatalf("current access within the unchanged ceiling = %t, %v", allowed, err)
	}
	if allowed, err := a.CheckZone(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationAdmin, environment.ID, zone); err != nil || allowed {
		t.Fatalf("unchanged ceiling overrode the current role = %t, %v", allowed, err)
	}
}

func TestServerCredentialMatchesSelectedTargets(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	assertServerCredentialTargets(t, a)
}

func assertServerCredentialTargets(t *testing.T, a *RelationshipAdapter) {
	t.Helper()
	ctx := t.Context()
	parents := useTestServerParents(a)
	credentialScopes := make(map[string][]CredentialGrant)
	owner := User("server-scope-owner")
	environment := Environment("server-scope-production")
	if err := a.Ensure(ctx, owner, RelationOwner, environment); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"server-a", "server-b"} {
		parents[id] = environment.ID
	}
	credential := owner
	credential.CredentialID = "two-servers"
	grants := []CredentialGrant{
		{EnvironmentID: environment.ID, ServerID: "server-a", Role: RelationOperator},
		{EnvironmentID: environment.ID, ServerID: "server-b", Role: RelationOperator},
	}
	credentialScopes[credential.CredentialID] = grants
	allowed, err := a.Check(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationViewer, environment)
	if err != nil || allowed {
		t.Fatalf("server scope manufactured whole-environment access: %t, %v", allowed, err)
	}
	for _, id := range []string{"server-a", "server-b"} {
		allowed, err := a.Check(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationOperator, Server(id))
		if err != nil || !allowed {
			t.Fatalf("matching server %s: %t, %v", id, allowed, err)
		}
		allowed, err = a.CheckZone(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationOperator, environment.ID, ZoneTarget{ServerID: id, ZoneID: "example.test."})
		if err != nil || !allowed {
			t.Fatalf("zone on matching server %s: %t, %v", id, allowed, err)
		}
	}
	for _, selected := range []int{1, 0} {
		credentialScopes[credential.CredentialID] = grants[selected : selected+1]
		for i, grant := range grants {
			allowed, err := a.Check(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationOperator, Server(grant.ServerID))
			if err != nil || allowed != (i == selected) {
				t.Fatalf("replacement server %s: %t, %v", grant.ServerID, allowed, err)
			}
		}
	}
	replacement := grants[0]
	replacement.Role = RelationViewer
	credentialScopes[credential.CredentialID] = []CredentialGrant{replacement}
	allowed, err = a.Check(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationOperator, Server(replacement.ServerID))
	if err != nil || allowed {
		t.Fatalf("old role survived replacement: %t, %v", allowed, err)
	}
	allowed, err = a.Check(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationViewer, Server(replacement.ServerID))
	if err != nil || !allowed {
		t.Fatalf("replacement viewer role unavailable: %t, %v", allowed, err)
	}
	if err := a.Delete(ctx, owner, RelationOwner, environment); err != nil {
		t.Fatal(err)
	}
	allowed, err = a.Check(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationViewer, Server(replacement.ServerID))
	if err != nil || allowed {
		t.Fatalf("ceiling survived owner's lost permissions: %t, %v", allowed, err)
	}
	delete(parents, replacement.ServerID)
	for _, resource := range []Resource{environment, Server("server-b")} {
		allowed, err := a.Check(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationViewer, resource)
		if err != nil || allowed {
			t.Fatalf("detached scope broadened to %s: %t, %v", resource.ID, allowed, err)
		}
	}
}
