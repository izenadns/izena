package authz

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestDiscoveryUsesOneCredentialScopeWithoutCachingActionChecks(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	ctx := t.Context()
	parents := useTestServerParents(a)
	parents["primary"] = "staging"
	ownerID := uuid.New()
	user := User(ownerID.String())
	for _, id := range []string{"production", "staging"} {
		if err := a.Ensure(ctx, user, RelationAdmin, Environment(id)); err != nil {
			t.Fatal(err)
		}
	}
	credential := user
	tokenID := uuid.New()
	credential.CredentialID = tokenID.String()
	reads := 0
	revoked := false
	grants, err := json.Marshal([]CredentialGrant{
		{EnvironmentID: "production", Role: RelationViewer},
		{EnvironmentID: "staging", ServerID: "primary", Role: RelationOperator},
	})
	if err != nil {
		t.Fatal(err)
	}
	loadCredential := func(_ context.Context, id uuid.UUID) (db.APITokenRecord, error) {
		reads++
		if revoked || id != tokenID {
			return db.APITokenRecord{}, db.ErrAPITokenNotFound
		}
		return db.APITokenRecord{ID: id, UserID: ownerID, Grants: grants}, nil
	}
	authorizer, err := NewRequestAuthorizer(a, activeTestPrincipals{}, loadCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.VisibleEnvironmentIDs(ctx, credential); !errors.Is(err, ErrAuthorizationStore) || reads != 0 {
		t.Fatalf("unadmitted discovery = %v, credential reads = %d", err, reads)
	}
	discovery, err := authorizer.Admit(ctx, credential)
	if err != nil {
		t.Fatal(err)
	}
	other := credential
	other.CredentialID = "other-credential"
	if _, err := a.Check(discovery, other, RelationViewer, Environment("production")); !errors.Is(err, ErrAuthorizationStore) || reads != 1 {
		t.Fatalf("check with another credential's admission = %v, credential reads = %d", err, reads)
	}
	ids, err := a.VisibleEnvironmentIDs(discovery, credential)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"production", "staging"}) {
		t.Fatalf("visible environments = %v", ids)
	}
	roles, err := a.EnvironmentRoles(discovery, credential, ids)
	if err != nil || len(roles) != 1 || roles["production"] != RelationViewer || reads != 1 {
		t.Fatalf("roles = %v, error = %v, credential reads = %d", roles, err, reads)
	}
	if err := authorizer.Authorize(discovery, credential, PermissionViewEnvironment, Environment("production")); err != nil || reads != 2 {
		t.Fatalf("environment authorization = %v, credential reads = %d", err, reads)
	}
	target := ZoneTarget{ServerID: "primary", ZoneID: "example."}
	if err := authorizer.AuthorizeZone(discovery, credential, PermissionOperateZone, "staging", target); err != nil || reads != 3 {
		t.Fatalf("zone authorization = %v, credential reads = %d", err, reads)
	}
	revoked = true
	err = authorizer.Authorize(discovery, credential, PermissionViewEnvironment, Environment("production"))
	if !errors.Is(err, ErrForbidden) || reads != 4 {
		t.Fatalf("action used stale scope: error = %v, credential reads = %d", err, reads)
	}
}

func TestScopedDiscoveryResolvesEachServerParentOncePerCall(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	ctx := t.Context()
	parents := useTestServerParents(a)
	user := User("holder")
	targets := []ZoneTarget{
		{ServerID: "primary", ZoneID: "one.example."},
		{ServerID: "primary", ZoneID: "two.example."},
		{ServerID: "secondary", ZoneID: "three.example."},
	}
	for _, id := range []string{"primary", "secondary"} {
		parents[id] = "production"
	}
	if err := a.EnsureEnvironmentGrant(ctx, user, RelationViewer, "production", targets); err != nil {
		t.Fatal(err)
	}
	parentReads := make(map[string]int)
	a.serverEnvironment = func(ctx context.Context, id string) (string, error) {
		parentReads[id]++
		return parents.lookup(ctx, id)
	}
	for call := 1; call <= 2; call++ {
		grants, err := a.ListPrincipalScopedGrants(ctx, user, "production")
		if err != nil || len(grants) != len(targets) {
			t.Fatalf("discovery = %+v, %v; want every zone", grants, err)
		}
		for _, id := range []string{"primary", "secondary"} {
			if reads := parentReads[id]; reads != call {
				t.Fatalf("server %s parent reads = %d after %d calls; want one per call", id, reads, call)
			}
		}
	}
}

func TestScopedDiscoveryEnforcesCredentialCeilingAndEffectiveRole(t *testing.T) {
	for _, grantPath := range []string{"direct", "group", "overlapping"} {
		t.Run(grantPath, func(t *testing.T) {
			a, close := newTestAdapter(t, activeTestPrincipals{})
			t.Cleanup(close)
			ctx := t.Context()
			parents := useTestServerParents(a)
			credentialScopes := make(map[string][]CredentialGrant)
			user := User("holder")
			grantee := user
			if grantPath != "direct" {
				grantee = Group("operators")
				if err := a.ReplaceGroupMembers(ctx, grantee.ID, activeGroupMembers(user)); err != nil {
					t.Fatal(err)
				}
			}
			parents["primary"] = "production"
			one := ZoneTarget{ServerID: "primary", ZoneID: "one.example."}
			two := ZoneTarget{ServerID: "primary", ZoneID: "two.example."}
			if err := a.EnsureEnvironmentGrant(ctx, grantee, RelationAdmin, "production", []ZoneTarget{one, two}); err != nil {
				t.Fatal(err)
			}
			if grantPath == "overlapping" {
				if err := a.EnsureEnvironmentGrant(ctx, user, RelationOperator, "production", []ZoneTarget{one, two}); err != nil {
					t.Fatal(err)
				}
			}
			grants, err := a.ListPrincipalScopedGrants(ctx, user, "production")
			if err != nil || len(grants) != 2 || grants[0].ServerID != one.ServerID || grants[0].ZoneID != one.ZoneID || grants[1].ServerID != two.ServerID || grants[1].ZoneID != two.ZoneID || grants[0].Relation != RelationAdmin || grants[1].Relation != RelationAdmin {
				t.Fatalf("effective discovery = %+v, %v; want both zones once at admin", grants, err)
			}
			if role, err := a.EffectiveZoneRole(ctx, user, "production", one); err != nil || role != grants[0].Relation {
				t.Fatalf("zone role = %q, %v; want discovered role %q", role, err, grants[0].Relation)
			}
			credential := user
			credential.CredentialID = "credential"
			credentialScopes[credential.CredentialID] = []CredentialGrant{{EnvironmentID: "production", ServerID: "primary", ZoneID: one.ZoneID, Role: RelationViewer}}
			grants, err = a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "production")
			if err != nil || len(grants) != 1 || grants[0].ZoneID != one.ZoneID || grants[0].Relation != RelationViewer {
				t.Fatalf("credential discovery = %+v, %v; want only zone one at viewer", grants, err)
			}
			if role, err := a.EffectiveZoneRole(admitTestCredential(t, ctx, credentialScopes, credential), credential, "production", one); err != nil || role != grants[0].Relation {
				t.Fatalf("zone role = %q, %v; want credential ceiling %q", role, err, grants[0].Relation)
			}
			if role, err := a.EffectiveZoneRole(admitTestCredential(t, ctx, credentialScopes, credential), credential, "production", two); err != nil || role != "" {
				t.Fatalf("sibling zone role = %q, %v; want no authority", role, err)
			}
			allGrants, err := a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "")
			if err != nil || len(allGrants) != 1 || allGrants[0].EnvironmentID != "production" || allGrants[0].Relation != RelationViewer {
				t.Fatalf("environment discovery = %+v, %v; want only effective production access", allGrants, err)
			}
			roles, err := a.EnvironmentRoles(ctx, user, []string{"production"})
			if err != nil || len(roles) != 0 {
				t.Fatalf("selected-zone grant manufactured environment authority: %+v, %v", roles, err)
			}
			credentialScopes[credential.CredentialID] = []CredentialGrant{{EnvironmentID: "staging", Role: RelationViewer}}
			grants, err = a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "production")
			if err != nil || len(grants) != 0 {
				t.Fatalf("unrelated ceiling leaked grants: %+v, %v", grants, err)
			}
		})
	}
}

func TestScopedDiscoveryIncludesCredentialZoneForEnvironmentWideHolder(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	ctx := t.Context()
	parents := useTestServerParents(a)
	credentialScopes := make(map[string][]CredentialGrant)
	user := User("holder")
	if err := a.Ensure(ctx, user, RelationOwner, Environment("production")); err != nil {
		t.Fatal(err)
	}
	if err := a.EnsureEnvironmentGrant(ctx, user, RelationAdmin, "production", []ZoneTarget{{ServerID: "unrelated", ZoneID: "other.example."}}); err != nil {
		t.Fatal(err)
	}
	parents["primary"] = "production"
	a.serverEnvironment = func(ctx context.Context, id string) (string, error) {
		if id == "unrelated" {
			return "", ErrAuthorizationStore
		}
		return parents.lookup(ctx, id)
	}
	user.CredentialID = "credential"
	credentialScopes[user.CredentialID] = []CredentialGrant{{EnvironmentID: "production", ServerID: "primary", ZoneID: "one.example.", Role: RelationOperator}}
	grants, err := a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, user), user, "production")
	if err != nil || len(grants) != 1 || grants[0].Relation != RelationOperator {
		t.Fatalf("credential discovery = %+v, %v", grants, err)
	}
}

func TestBoundZoneRoleCombinesInheritedAndExactZoneGrants(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	ctx := t.Context()
	user := User("holder")
	environment := Environment("production")
	target := ZoneTarget{ServerID: "primary", ZoneID: "one.example."}
	sibling := ZoneTarget{ServerID: target.ServerID, ZoneID: "other.example."}
	if err := a.Ensure(ctx, user, RelationViewer, environment); err != nil {
		t.Fatal(err)
	}
	if err := a.EnsureEnvironmentGrant(ctx, user, RelationAdmin, environment.ID, []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		target ZoneTarget
		want   Relation
	}{
		{target, RelationAdmin},
		{sibling, RelationViewer},
	} {
		role, err := a.EffectiveZoneRole(ctx, user, environment.ID, test.target)
		if err != nil || role != test.want {
			t.Fatalf("zone role for %q = %q, %v; want %q", test.target.ZoneID, role, err, test.want)
		}
	}
	if err := a.Ensure(ctx, user, RelationOwner, environment); err != nil {
		t.Fatal(err)
	}
	if role, err := a.EffectiveZoneRole(ctx, user, environment.ID, target); err != nil || role != RelationOwner {
		t.Fatalf("environment owner zone role = %q, %v; want owner", role, err)
	}
}

func TestScopedDiscoveryIncludesCredentialServerWithoutEnvironmentAuthority(t *testing.T) {
	for _, viaGroup := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct owner", true: "group owner"}[viaGroup], func(t *testing.T) {
			a, close := newTestAdapter(t, activeTestPrincipals{})
			t.Cleanup(close)
			ctx := t.Context()
			parents := useTestServerParents(a)
			credentialScopes := make(map[string][]CredentialGrant)
			owner := User("holder")
			grantee := owner
			if viaGroup {
				grantee = Group("readers")
				if err := a.ReplaceGroupMembers(ctx, grantee.ID, activeGroupMembers(owner)); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.Ensure(ctx, grantee, RelationOperator, Environment("production")); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"primary", "secondary", "sibling"} {
				parents[id] = "production"
			}
			credential := owner
			credential.CredentialID = "credential"
			credentialScopes[credential.CredentialID] = []CredentialGrant{
				{EnvironmentID: "production", ServerID: "primary", Role: RelationAdmin},
				{EnvironmentID: "production", ServerID: "secondary", Role: RelationViewer},
			}
			want := []ScopedRole{
				{EnvironmentID: "production", ServerID: "primary", Relation: RelationOperator},
				{EnvironmentID: "production", ServerID: "secondary", Relation: RelationViewer},
			}
			for _, environmentID := range []string{"production", ""} {
				grants, err := a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, environmentID)
				if err != nil || !slices.Equal(grants, want) {
					t.Fatalf("server discovery for %q = %+v, %v; want %+v", environmentID, grants, err, want)
				}
			}
			roles, err := a.EnvironmentRoles(admitTestCredential(t, ctx, credentialScopes, credential), credential, []string{"production"})
			if err != nil || len(roles) != 0 {
				t.Fatalf("server scope manufactured environment authority: %+v, %v", roles, err)
			}
			if allowed, err := a.Check(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationViewer, Server("sibling")); err != nil || allowed {
				t.Fatalf("server scope reached sibling: %t, %v", allowed, err)
			}
			if err := a.Delete(ctx, grantee, RelationOperator, Environment("production")); err != nil {
				t.Fatal(err)
			}
			grants, err := a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "production")
			if err != nil || len(grants) != 0 {
				t.Fatalf("server discovery survived revoked owner access: %+v, %v", grants, err)
			}
		})
	}
}

func TestScopedDiscoveryRetainsExactPrincipalAndInheritedCredentialZoneScopes(t *testing.T) {
	for _, test := range []struct {
		name      string
		principal Principal
		grantee   Principal
		inherited bool
	}{
		{name: "user", principal: User("reader"), grantee: User("reader")},
		{name: "group", principal: User("reader"), grantee: Group("readers")},
		{name: "service account", principal: ServiceAccount("reader"), grantee: ServiceAccount("reader")},
		{name: "inherited user credential", principal: User("reader"), grantee: User("reader"), inherited: true},
		{name: "inherited group credential", principal: User("reader"), grantee: Group("readers"), inherited: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, close := newTestAdapter(t, activeTestPrincipals{})
			t.Cleanup(close)
			ctx := t.Context()
			parents := useTestServerParents(a)
			credentialScopes := make(map[string][]CredentialGrant)
			if test.grantee.Kind == PrincipalGroup {
				if err := a.ReplaceGroupMembers(ctx, test.grantee.ID, activeGroupMembers(test.principal)); err != nil {
					t.Fatal(err)
				}
			}
			targets := []ZoneTarget{{ServerID: "primary", ZoneID: "one.example."}, {ServerID: "secondary", ZoneID: "two.example."}}
			for _, target := range targets {
				parents[target.ServerID] = "production"
			}
			if err := a.EnsureEnvironmentGrant(ctx, test.grantee, RelationOperator, "production", targets); err != nil {
				t.Fatal(err)
			}
			principal := test.principal
			if test.inherited {
				principal.CredentialID = "inherited"
				credentialScopes[principal.CredentialID] = nil
			}
			ctx = admitTestCredential(t, ctx, credentialScopes, principal)
			grants, err := a.ListPrincipalScopedGrants(ctx, principal, "")
			if err != nil || len(grants) != len(targets) {
				t.Fatalf("zone discovery = %+v, %v; want both independent exact scopes", grants, err)
			}
			for index, target := range targets {
				grant := grants[index]
				if grant.EnvironmentID != "production" || grant.ServerID != target.ServerID || grant.ZoneID != target.ZoneID || grant.Relation != RelationOperator {
					t.Fatalf("discovered scope = %+v; want exact %+v at operator", grant, target)
				}
			}
			roles, err := a.EnvironmentRoles(ctx, principal, []string{"production"})
			if err != nil || len(roles) != 0 {
				t.Fatalf("zone scopes manufactured environment roles: %+v, %v", roles, err)
			}
			for _, resource := range []Resource{Environment("production"), Server("primary"), Server("secondary")} {
				if allowed, err := a.Check(ctx, principal, RelationViewer, resource); err != nil || allowed {
					t.Fatalf("zone scope manufactured authority on %+v: %t, %v", resource, allowed, err)
				}
			}
			for _, target := range []ZoneTarget{{ServerID: "primary", ZoneID: "two.example."}, {ServerID: "secondary", ZoneID: "one.example."}} {
				if allowed, err := a.CheckZone(ctx, principal, RelationViewer, "production", target); err != nil || allowed {
					t.Fatalf("zone scope reached sibling %+v: %t, %v", target, allowed, err)
				}
			}
			if test.grantee.Kind == PrincipalGroup {
				if err := a.ReplaceGroupMembers(ctx, test.grantee.ID, nil); err != nil {
					t.Fatal(err)
				}
			} else if err := a.DeleteEnvironmentGrant(ctx, test.grantee, RelationOperator, "production", targets); err != nil {
				t.Fatal(err)
			}
			grants, err = a.ListPrincipalScopedGrants(ctx, principal, "")
			if err != nil || len(grants) != 0 {
				t.Fatalf("discovery retained revoked scopes: %+v, %v", grants, err)
			}
		})
	}
}

func TestScopedDiscoveryServerCeilingKeepsOnlyOwnersExactZones(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	ctx := t.Context()
	parents := useTestServerParents(a)
	credentialScopes := make(map[string][]CredentialGrant)
	owner := User("holder")
	parents["primary"] = "production"
	target := ZoneTarget{ServerID: "primary", ZoneID: "one.example."}
	if err := a.EnsureEnvironmentGrant(ctx, owner, RelationAdmin, "production", []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	credential := owner
	credential.CredentialID = "credential"
	credentialScopes[credential.CredentialID] = []CredentialGrant{{EnvironmentID: "production", ServerID: "primary", Role: RelationOperator}}
	grants, err := a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "production")
	if err != nil || len(grants) != 1 || grants[0].ServerID != target.ServerID || grants[0].ZoneID != target.ZoneID || grants[0].Relation != RelationOperator {
		t.Fatalf("server ceiling and zone-only owner discovery = %+v, %v; want only owner's exact zone at operator", grants, err)
	}
	if allowed, err := a.CheckZone(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationViewer, "production", ZoneTarget{ServerID: "primary", ZoneID: "other.example."}); err != nil || allowed {
		t.Fatalf("server ceiling expanded owner access to sibling zone: %t, %v", allowed, err)
	}
	if err := a.DeleteEnvironmentGrant(ctx, owner, RelationAdmin, "production", []ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	grants, err = a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "production")
	if err != nil || len(grants) != 0 {
		t.Fatalf("server ceiling retained revoked owner zone: %+v, %v", grants, err)
	}
}

func TestScopedDiscoveryUnionsCredentialServerAndZoneScopes(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	assertScopedDiscoveryUnion(t, a)
}

func assertScopedDiscoveryUnion(t *testing.T, a *RelationshipAdapter) {
	t.Helper()
	ctx := t.Context()
	parents := useTestServerParents(a)
	credentialScopes := make(map[string][]CredentialGrant)
	owner := User("holder")
	for _, id := range []string{"production", "staging"} {
		if err := a.Ensure(ctx, owner, RelationOwner, Environment(id)); err != nil {
			t.Fatal(err)
		}
	}
	for _, grant := range []CredentialGrant{
		{EnvironmentID: "production", ServerID: "primary"},
		{EnvironmentID: "production", ServerID: "secondary"},
		{EnvironmentID: "production", ServerID: "unselected"},
		{EnvironmentID: "staging", ServerID: "staged"},
	} {
		parents[grant.ServerID] = grant.EnvironmentID
	}
	credential := owner
	credential.CredentialID = "credential"
	credentialScopes[credential.CredentialID] = []CredentialGrant{
		{EnvironmentID: "production", ServerID: "primary", Role: RelationOperator},
		{EnvironmentID: "production", ServerID: "secondary", ZoneID: "one.example.", Role: RelationViewer},
		{EnvironmentID: "staging", ServerID: "staged", Role: RelationOwner},
	}
	grants, err := a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "")
	if err != nil || len(grants) != 3 || grants[0].ServerID != "primary" || grants[0].ZoneID != "" || grants[0].Relation != RelationOperator || grants[1].ServerID != "secondary" || grants[1].ZoneID != "one.example." || grants[1].Relation != RelationViewer || grants[2].ServerID != "staged" || grants[2].ZoneID != "" || grants[2].Relation != RelationOwner {
		t.Fatalf("combined scope discovery = %+v, %v", grants, err)
	}
	grants, err = a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "production")
	if err != nil || len(grants) != 2 {
		t.Fatalf("filtered combined scope discovery = %+v, %v", grants, err)
	}
	for _, target := range []ZoneTarget{{ServerID: "secondary", ZoneID: "other.example."}, {ServerID: "unselected", ZoneID: "one.example."}} {
		if allowed, err := a.CheckZone(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationViewer, "production", target); err != nil || allowed {
			t.Fatalf("combined scopes reached unselected zone %+v: %t, %v", target, allowed, err)
		}
	}
	if err := a.Delete(ctx, owner, RelationOwner, Environment("production")); err != nil {
		t.Fatal(err)
	}
	grants, err = a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "")
	if err != nil || len(grants) != 1 || grants[0].EnvironmentID != "staging" {
		t.Fatalf("combined scopes retained revoked environment: %+v, %v", grants, err)
	}
}

func TestScopedDiscoveryOmitsDetachedAndReboundCredentialTargets(t *testing.T) {
	for _, zoneID := range []string{"", "selected.example."} {
		t.Run("zone="+zoneID, func(t *testing.T) {
			a, close := newTestAdapter(t, activeTestPrincipals{})
			t.Cleanup(close)
			ctx := t.Context()
			parents := useTestServerParents(a)
			credentialScopes := make(map[string][]CredentialGrant)
			owner := User("holder")
			for _, id := range []string{"production", "staging"} {
				if err := a.Ensure(ctx, owner, RelationOwner, Environment(id)); err != nil {
					t.Fatal(err)
				}
			}
			parents["primary"] = "production"
			credential := owner
			credential.CredentialID = "credential"
			ceiling := CredentialGrant{EnvironmentID: "production", ServerID: "primary", ZoneID: zoneID, Role: RelationAdmin}
			credentialScopes[credential.CredentialID] = []CredentialGrant{ceiling}
			grants, err := a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "")
			if err != nil || len(grants) != 1 || grants[0].ZoneID != zoneID || grants[0].Relation != RelationAdmin {
				t.Fatalf("attached credential discovery = %+v, %v", grants, err)
			}
			delete(parents, "primary")
			grants, err = a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "")
			if err != nil || len(grants) != 0 {
				t.Fatalf("detached credential discovery = %+v, %v", grants, err)
			}
			parents["primary"] = "staging"
			grants, err = a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "")
			if err != nil || len(grants) != 0 {
				t.Fatalf("credential escaped its original environment: %+v, %v", grants, err)
			}
			current := ceiling
			current.EnvironmentID = "staging"
			credentialScopes[credential.CredentialID] = []CredentialGrant{ceiling, current}
			grants, err = a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "")
			if err != nil || len(grants) != 1 || grants[0].EnvironmentID != "staging" || grants[0].ServerID != "primary" || grants[0].ZoneID != zoneID || grants[0].Relation != RelationAdmin {
				t.Fatalf("rebound credential discovery = %+v, %v; want only the current environment grant", grants, err)
			}
		})
	}
}

func TestScopedDiscoveryPreservesInheritedEnvironmentAuthority(t *testing.T) {
	a, close := newTestAdapter(t, activeTestPrincipals{})
	t.Cleanup(close)
	ctx := t.Context()
	parents := useTestServerParents(a)
	credentialScopes := make(map[string][]CredentialGrant)
	owner := User("holder")
	if err := a.Ensure(ctx, owner, RelationOperator, Environment("production")); err != nil {
		t.Fatal(err)
	}
	parents["primary"] = "production"
	credential := owner
	credential.CredentialID = "inherited"
	credentialScopes[credential.CredentialID] = nil
	grants, err := a.ListPrincipalScopedGrants(admitTestCredential(t, ctx, credentialScopes, credential), credential, "")
	if err != nil || len(grants) != 0 {
		t.Fatalf("inherited environment role was projected as scoped grants: %+v, %v", grants, err)
	}
	roles, err := a.EnvironmentRoles(admitTestCredential(t, ctx, credentialScopes, credential), credential, []string{"production"})
	if err != nil || len(roles) != 1 || roles["production"] != RelationOperator {
		t.Fatalf("inherited environment roles = %+v, %v", roles, err)
	}
	if allowed, err := a.CheckZone(admitTestCredential(t, ctx, credentialScopes, credential), credential, RelationOperator, "production", ZoneTarget{ServerID: "primary", ZoneID: "any.example."}); err != nil || !allowed {
		t.Fatalf("inherited environment role lost zone authority: %t, %v", allowed, err)
	}
}
