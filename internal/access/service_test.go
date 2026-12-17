package access

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
)

type accessTestAuthorizer struct {
	denyDelete bool
	deny       bool
	actor      *authz.Principal
}

func unavailableTestCredential(context.Context, uuid.UUID, bool) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

func (a accessTestAuthorizer) RequireGlobalAdministrator(ctx context.Context, actor authz.Principal) error {
	if a.actor != nil {
		*a.actor = actor
	}
	return a.Authorize(ctx, actor, authz.RelationAdmin, authz.System())
}

func (a accessTestAuthorizer) Authorize(_ context.Context, _ authz.Principal, relation authz.Relation, _ authz.Resource) error {
	if a.deny || a.denyDelete && relation == authz.RelationOwner {
		return authz.ErrForbidden
	}
	return nil
}

func (a *accessTestAuthorizer) ResourceRole(_ context.Context, _ authz.Principal, _ authz.Resource, roles ...authz.Relation) (authz.Relation, error) {
	if !a.deny && len(roles) != 0 {
		return roles[0], nil
	}
	return "", nil
}

type accessTestRelationships struct {
	grants            []authz.Relationship
	admins            []authz.Principal
	ownerRetentionErr error
}

func (r accessTestRelationships) ListGlobalAdministrators(context.Context) ([]authz.Principal, error) {
	return r.admins, nil
}
func (accessTestRelationships) EnsureGlobalAdministrator(context.Context, authz.Principal) error {
	return nil
}
func (accessTestRelationships) DeleteGlobalAdministrator(context.Context, authz.Principal) error {
	return nil
}

func (accessTestRelationships) Ensure(context.Context, authz.Principal, authz.Relation, authz.Resource) error {
	return nil
}
func (accessTestRelationships) Delete(context.Context, authz.Principal, authz.Relation, authz.Resource) error {
	return nil
}
func (accessTestRelationships) ChangeEnvironmentGrant(context.Context, authz.Principal, authz.Relation, authz.Relation, uuid.UUID, []authz.ZoneTarget, []authz.ZoneTarget) error {
	return nil
}
func (r accessTestRelationships) ReadEnvironmentGrants(_ context.Context, environmentID uuid.UUID, principal authz.Principal) ([]authz.Relationship, error) {
	return testGrantRows(r.grants, environmentID, principal), nil
}
func testGrantRows(rows []authz.Relationship, environmentID uuid.UUID, principal authz.Principal) []authz.Relationship {
	var grants []authz.Relationship
	for _, row := range rows {
		if principal == (authz.Principal{}) || row.Principal == principal {
			if row.Resource == authz.Environment(environmentID) || row.Resource.EnvironmentID == environmentID {
				grants = append(grants, row)
			}
		}
	}
	return grants
}
func (r accessTestRelationships) EnsureEnvironmentOwnerRetained(context.Context, authz.Principal, uuid.UUID) error {
	return r.ownerRetentionErr
}

type accessTestDirectory struct {
	users                map[uuid.UUID]db.UserRecord
	groups               map[uuid.UUID]db.GroupRecord
	accounts             map[uuid.UUID]db.ServiceAccountRecord
	lookupErr            error
	rows                 []db.GrantIdentityRecord
	total                int64
	err                  error
	environmentErr       error
	environmentReads     int
	identityReads        int
	search, kind         string
	limit, offset, reads int
	parents              map[uuid.UUID]uuid.UUID
	serverBatches        [][]uuid.UUID
}

func (d *accessTestDirectory) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	d.environmentReads++
	return db.EnvironmentRecord{ID: id}, d.environmentErr
}

func (d *accessTestDirectory) ServerParents(_ context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error) {
	d.serverBatches = append(d.serverBatches, slices.Clone(ids))
	parents := make(map[uuid.UUID]uuid.UUID)
	for _, id := range ids {
		if parent, ok := d.parents[id]; ok {
			parents[id] = parent
		}
	}
	return parents, nil
}

func (d *accessTestDirectory) GrantIdentities(_ context.Context, idsByKind map[string][]uuid.UUID) ([]db.GrantIdentityRecord, error) {
	d.identityReads++
	if d.lookupErr != nil {
		return nil, d.lookupErr
	}
	var records []db.GrantIdentityRecord
	for kind, ids := range idsByKind {
		for _, id := range ids {
			switch authz.PrincipalKind(kind) {
			case authz.PrincipalUser:
				if user, ok := d.users[id]; ok {
					records = append(records, db.GrantIdentityRecord{ID: id, Kind: kind, Name: user.DisplayName, Email: user.Email, Active: user.Status == "active"})
				}
			case authz.PrincipalGroup:
				if group, ok := d.groups[id]; ok {
					records = append(records, db.GrantIdentityRecord{ID: id, Kind: kind, Name: group.Name, Active: true})
				}
			case authz.PrincipalServiceAccount:
				if account, ok := d.accounts[id]; ok {
					records = append(records, db.GrantIdentityRecord{ID: id, Kind: kind, Name: account.Name, Active: account.Status == "active"})
				}
			}
		}
	}
	return records, nil
}

func accessTestDirectoryWithAccount(id uuid.UUID) *accessTestDirectory {
	return &accessTestDirectory{accounts: map[uuid.UUID]db.ServiceAccountRecord{
		id: {ID: id, Name: "bot", Status: "active"},
	}}
}

func (d *accessTestDirectory) withServer(environmentID, serverID uuid.UUID) *accessTestDirectory {
	d.parents = map[uuid.UUID]uuid.UUID{serverID: environmentID}
	return d
}
func (d *accessTestDirectory) ListGrantableIdentities(_ context.Context, search, kind string, limit, offset int) ([]db.GrantIdentityRecord, int64, error) {
	d.reads++
	d.search, d.kind, d.limit, d.offset = search, kind, limit, offset
	return d.rows, d.total, d.err
}

type accessTestStatus struct {
	disabled map[uuid.UUID]bool
}

func (s accessTestStatus) AllowsBrowserPrincipal(_ context.Context, principal authz.Principal) bool {
	return !s.disabled[principal.ID]
}

type accessTestZoneCatalog struct {
	ids   []authz.ZoneTarget
	err   error
	check func(context.Context) (bool, error)
}

func (c accessTestZoneCatalog) ValidateZoneTargets(_ context.Context, _ authz.Principal, _ authz.Relation, _ uuid.UUID, targets []authz.ZoneTarget) (func(context.Context) (bool, error), error) {
	if c.err != nil {
		return nil, c.err
	}
	for _, target := range targets {
		if !slices.Contains(c.ids, target) {
			return nil, nil
		}
	}
	if c.check != nil {
		return c.check, nil
	}
	return func(context.Context) (bool, error) { return true, nil }, nil
}

func TestDeleteOwnerRequiresEnvironmentDeletePermission(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	relationships := accessTestRelationships{grants: []authz.Relationship{{
		Principal: authz.ServiceAccount(accountID), Relation: authz.RelationOwner, Resource: authz.Environment(environmentID),
	}}}
	service, err := NewService(accessTestAuthorizer{denyDelete: true}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{}, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.ChangeGrant(context.Background(), authz.User(uuid.New()), environmentID, authz.ServiceAccount(accountID), new(authz.RelationOwner), nil, "", nil)
	if !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("DeleteRole() error = %v, want forbidden", err)
	}
	principal := authz.ServiceAccount(accountID)
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, nil, new(authz.RelationOwner), ScopeAllZones, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("owner creation error = %v", err)
	}
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), new(authz.RelationOwner), ScopeAllZones, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("owner promotion error = %v", err)
	}
	service.authorizer = accessTestAuthorizer{}
	relationships.ownerRetentionErr = authz.ErrLastOwner
	service.relationships = relationships
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationOwner), nil, "", nil); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatalf("last owner deletion error = %v", err)
	}
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationOwner), new(authz.RelationViewer), ScopeAllZones, nil); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatalf("last owner demotion error = %v", err)
	}
}

func TestUpdateEmptyOwnerGroupRequiresOwnerAuthority(t *testing.T) {
	environmentID, groupID := uuid.New(), uuid.New()
	relationships := accessTestRelationships{grants: []authz.Relationship{{
		Principal: authz.Group(groupID), Relation: authz.RelationOwner, Resource: authz.Environment(environmentID),
	}}}
	directory := &accessTestDirectory{groups: map[uuid.UUID]db.GroupRecord{groupID: {ID: groupID, Name: "empty"}}}
	service, err := NewService(accessTestAuthorizer{denyDelete: true}, relationships, directory, accessTestLocker{}, accessTestZoneCatalog{}, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, authz.Group(groupID), new(authz.RelationOwner), new(authz.RelationViewer), ScopeAllZones, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("admin downgraded an owner grant: %v", err)
	}
	service.authorizer = accessTestAuthorizer{}
	if _, err := service.ChangeGrant(context.Background(), authz.User(uuid.New()), environmentID, authz.Group(groupID), new(authz.RelationOwner), new(authz.RelationViewer), ScopeAllZones, nil); err != nil {
		t.Fatalf("Update(empty owner group) error = %v, want nil", err)
	}
}

type accessTestLocker struct{ before func() }

func (l accessTestLocker) Lock(ctx context.Context, operation func(context.Context) error) error {
	if l.before != nil {
		l.before()
	}
	return operation(ctx)
}

func TestListIdentitiesReadsBoundedDirectoryPageAfterAuthorization(t *testing.T) {
	identityID := uuid.New()
	directory := &accessTestDirectory{
		rows:  []db.GrantIdentityRecord{{ID: identityID, Kind: "user", Name: "Admin", Email: "admin@example.test", Active: true}},
		total: 1201,
	}
	service, err := NewService(accessTestAuthorizer{}, accessTestRelationships{}, directory, accessTestLocker{}, accessTestZoneCatalog{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.ListIdentities(t.Context(), authz.User(uuid.New()), uuid.New(), " admin ", authz.PrincipalUser, 0, 1200)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1201 || page.Limit != 50 || page.Offset != 1200 || len(page.Items) != 1 || page.Items[0].ID != identityID || page.Items[0].Kind != "user" || page.Items[0].Email != "admin@example.test" {
		t.Fatalf("directory page = %+v", page)
	}
	if directory.search != "admin" || directory.kind != "user" || directory.limit != 50 || directory.offset != 1200 {
		t.Fatalf("directory request = %q/%q/%d/%d", directory.search, directory.kind, directory.limit, directory.offset)
	}
	service.authorizer = accessTestAuthorizer{deny: true}
	if _, err := service.ListIdentities(t.Context(), authz.User(uuid.New()), uuid.New(), "", "", 50, 0); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("unauthorized directory read = %v", err)
	}
	if directory.reads != 1 {
		t.Fatal("unauthorized request read the directory")
	}
}

type scopedAccessRelationships struct {
	accessTestRelationships
	memberships []authz.Relationship
	zones       []authz.Relationship
}

type failingScopeReplacement struct {
	*scopedAccessRelationships
	err error
}

func (r failingScopeReplacement) ChangeEnvironmentGrant(context.Context, authz.Principal, authz.Relation, authz.Relation, uuid.UUID, []authz.ZoneTarget, []authz.ZoneTarget) error {
	return r.err
}

type failingPrincipalZoneGrantListing struct {
	*scopedAccessRelationships
	err error
}

func (r failingPrincipalZoneGrantListing) ReadEnvironmentGrants(context.Context, uuid.UUID, authz.Principal) ([]authz.Relationship, error) {
	return nil, r.err
}

type grantRefreshes struct {
	calls       int
	environment uuid.UUID
	targets     []authz.ZoneTarget
}

func (g *grantRefreshes) InvalidateUntrackedZones(_ context.Context, environment uuid.UUID, targets []authz.ZoneTarget) {
	g.calls++
	g.environment = environment
	g.targets = targets
}

func TestScopeReplacementFailurePreservesExistingGrant(t *testing.T) {
	for _, scope := range []Scope{ScopeAllZones, ScopeSelectedZones} {
		t.Run(string(scope), func(t *testing.T) {
			environmentID, accountID := uuid.New(), uuid.New()
			principal := authz.ServiceAccount(accountID)
			target := authz.ZoneTarget{ServerID: uuid.New(), ZoneID: "example.org."}
			original := authz.Relationship{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)}
			relationships := &scopedAccessRelationships{}
			var targets []authz.ZoneTarget
			if scope == ScopeSelectedZones {
				relationships.memberships = []authz.Relationship{original}
				targets = []authz.ZoneTarget{target}
			} else {
				original.Resource = authz.Zone(environmentID, target)
				relationships.zones = []authz.Relationship{original}
			}
			unavailable := errors.New("authorization write unavailable")
			var refresh grantRefreshes
			service, err := NewService(accessTestAuthorizer{}, failingScopeReplacement{relationships, unavailable}, accessTestDirectoryWithAccount(accountID).withServer(environmentID, target.ServerID), accessTestLocker{}, accessTestZoneCatalog{ids: []authz.ZoneTarget{target}}, &refresh)
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), new(authz.RelationViewer), scope, targets)
			if !errors.Is(err, unavailable) {
				t.Fatalf("replacement error = %v, want unavailable", err)
			}
			if refresh.calls != 0 {
				t.Fatal("failed grant triggered an inventory refresh")
			}
			if scope == ScopeSelectedZones {
				if !slices.Equal(relationships.memberships, []authz.Relationship{original}) || len(relationships.zones) != 0 {
					t.Fatalf("failed replacement changed original all-zones grant: %+v / %+v", relationships.memberships, relationships.zones)
				}
			} else if !slices.Equal(relationships.zones, []authz.Relationship{original}) || len(relationships.memberships) != 0 {
				t.Fatalf("failed replacement changed original selected-zone grant: %+v / %+v", relationships.memberships, relationships.zones)
			}
		})
	}
}

func TestDeleteRoleDoesNotRevokeGrantWhenScopeReadFails(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	principal := authz.ServiceAccount(accountID)
	original := authz.Relationship{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)}
	relationships := &scopedAccessRelationships{memberships: []authz.Relationship{original}}
	unavailable := errors.New("authorization read unavailable")
	service, err := NewService(accessTestAuthorizer{}, failingPrincipalZoneGrantListing{relationships, unavailable}, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), nil, "", nil); !errors.Is(err, unavailable) {
		t.Fatalf("delete error = %v, want unavailable", err)
	}
	if !slices.Equal(relationships.memberships, []authz.Relationship{original}) {
		t.Fatalf("failed scope read revoked original grant: %+v", relationships.memberships)
	}
}

func (r *scopedAccessRelationships) Ensure(_ context.Context, principal authz.Principal, relation authz.Relation, resource authz.Resource) error {
	for _, item := range r.memberships {
		if item.Principal == principal && item.Relation == relation && item.Resource == resource {
			return nil
		}
	}
	r.memberships = append(r.memberships, authz.Relationship{Principal: principal, Relation: relation, Resource: resource})
	return nil
}

func (r *scopedAccessRelationships) Delete(_ context.Context, principal authz.Principal, relation authz.Relation, resource authz.Resource) error {
	filtered := r.memberships[:0]
	for _, item := range r.memberships {
		if item.Principal == principal && item.Relation == relation && item.Resource == resource {
			continue
		}
		filtered = append(filtered, item)
	}
	r.memberships = filtered
	return nil
}

func (r *scopedAccessRelationships) EnsureZone(_ context.Context, principal authz.Principal, relation authz.Relation, environmentID uuid.UUID, zoneID authz.ZoneTarget) error {
	for _, item := range r.zones {
		if item.Principal == principal && item.Relation == relation && item.Resource == authz.Zone(environmentID, zoneID) {
			return nil
		}
	}
	r.zones = append(r.zones, authz.Relationship{Principal: principal, Relation: relation, Resource: authz.Zone(environmentID, zoneID)})
	return nil
}

func (r *scopedAccessRelationships) EnsureZones(ctx context.Context, principal authz.Principal, relation authz.Relation, environmentID uuid.UUID, zoneIDs []authz.ZoneTarget) error {
	for _, zoneID := range zoneIDs {
		if err := r.EnsureZone(ctx, principal, relation, environmentID, zoneID); err != nil {
			return err
		}
	}
	return nil
}

func (r *scopedAccessRelationships) DeleteZone(_ context.Context, principal authz.Principal, relation authz.Relation, environmentID uuid.UUID, zoneID authz.ZoneTarget) error {
	filtered := r.zones[:0]
	for _, item := range r.zones {
		if item.Principal == principal && item.Relation == relation && item.Resource == authz.Zone(environmentID, zoneID) {
			continue
		}
		filtered = append(filtered, item)
	}
	r.zones = filtered
	return nil
}

func (r *scopedAccessRelationships) DeleteZones(ctx context.Context, principal authz.Principal, relation authz.Relation, environmentID uuid.UUID, zoneIDs []authz.ZoneTarget) error {
	for _, zoneID := range zoneIDs {
		if err := r.DeleteZone(ctx, principal, relation, environmentID, zoneID); err != nil {
			return err
		}
	}
	return nil
}

func (r *scopedAccessRelationships) ChangeEnvironmentGrant(ctx context.Context, principal authz.Principal, oldRelation, newRelation authz.Relation, environmentID uuid.UUID, oldZoneTargets, newZoneTargets []authz.ZoneTarget) error {
	resource := authz.Environment(environmentID)
	if oldRelation != "" {
		if len(oldZoneTargets) == 0 {
			if err := r.Delete(ctx, principal, oldRelation, resource); err != nil {
				return err
			}
		} else if err := r.DeleteZones(ctx, principal, oldRelation, environmentID, oldZoneTargets); err != nil {
			return err
		}
	}
	if newRelation == "" {
		return nil
	}
	if len(newZoneTargets) == 0 {
		return r.Ensure(ctx, principal, newRelation, resource)
	}
	return r.EnsureZones(ctx, principal, newRelation, environmentID, newZoneTargets)
}

func (r *scopedAccessRelationships) ReadEnvironmentGrants(_ context.Context, environmentID uuid.UUID, principal authz.Principal) ([]authz.Relationship, error) {
	if principal == (authz.Principal{}) {
		return nil, authz.ErrAuthorizationStore
	}
	return append(testGrantRows(r.memberships, environmentID, principal), testGrantRows(r.zones, environmentID, principal)...), nil
}

func TestGrantMutationsDoNotReadOtherPrincipalsZoneGrants(t *testing.T) {
	for _, operation := range []string{"create", "update", "delete"} {
		t.Run(operation, func(t *testing.T) {
			environmentID, accountID := uuid.New(), uuid.New()
			principal := authz.ServiceAccount(accountID)
			target := authz.ZoneTarget{ServerID: uuid.New(), ZoneID: "selected.example."}
			unchanged := []authz.Relationship{
				{Principal: authz.Group(uuid.New()), Relation: authz.RelationViewer, Resource: authz.Zone(environmentID, target)},
				{Principal: principal, Relation: authz.RelationOperator, Resource: authz.Zone(uuid.New(), target)},
			}
			relationships := &scopedAccessRelationships{zones: slices.Clone(unchanged)}
			if operation != "create" {
				if err := relationships.EnsureZone(t.Context(), principal, authz.RelationViewer, environmentID, target); err != nil {
					t.Fatal(err)
				}
			}
			service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID).withServer(environmentID, target.ServerID), accessTestLocker{}, accessTestZoneCatalog{ids: []authz.ZoneTarget{target}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch operation {
			case "create":
				_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, nil, new(authz.RelationViewer), ScopeSelectedZones, []authz.ZoneTarget{target})
			case "update":
				_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), new(authz.RelationOperator), ScopeSelectedZones, []authz.ZoneTarget{target})
			case "delete":
				_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), nil, "", nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			expected := slices.Clone(unchanged)
			if operation != "delete" {
				relation := authz.RelationViewer
				if operation == "update" {
					relation = authz.RelationOperator
				}
				expected = append(expected, authz.Relationship{Principal: principal, Relation: relation, Resource: authz.Zone(environmentID, target)})
			}
			if !slices.Equal(relationships.zones, expected) {
				t.Fatalf("zone grants = %+v, want %+v", relationships.zones, expected)
			}
		})
	}
}

func TestCreateGrantChecksEnvironmentAfterAuthorizationAndInsideLock(t *testing.T) {
	environmentID := uuid.New()
	actor, principal := authz.User(uuid.New()), authz.ServiceAccount(uuid.New())
	relationships := &scopedAccessRelationships{}
	store := &accessTestDirectory{}
	locker := accessTestLocker{before: func() { store.environmentErr = db.ErrEnvironmentNotFound }}
	service, err := NewService(accessTestAuthorizer{deny: true}, relationships, store, locker, accessTestZoneCatalog{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ChangeGrant(t.Context(), actor, environmentID, principal, nil, new(authz.RelationOwner), ScopeAllZones, nil); !errors.Is(err, authz.ErrForbidden) || store.environmentReads != 0 {
		t.Fatalf("denied create = %v, environment reads = %d", err, store.environmentReads)
	}
	store.environmentErr = nil
	service.authorizer = accessTestAuthorizer{}
	if _, err := service.ChangeGrant(t.Context(), actor, environmentID, principal, nil, new(authz.RelationOwner), ScopeAllZones, nil); !errors.Is(err, environment.ErrEnvironmentNotFound) {
		t.Fatalf("create after environment deletion = %v, want environment not found", err)
	}
	if len(relationships.memberships) != 0 || store.identityReads != 0 {
		t.Fatalf("missing environment caused a grant write or principal lookup")
	}
}

func TestListResolvesEachPrincipalOnceAcrossGrantScopes(t *testing.T) {
	environmentID, sharedID, serverID := uuid.New(), uuid.New(), uuid.New()
	account, team := authz.ServiceAccount(sharedID), authz.Group(sharedID)
	targets := []authz.ZoneTarget{{ServerID: serverID, ZoneID: "a.example."}, {ServerID: serverID, ZoneID: "z.example."}}
	detached := authz.ZoneTarget{ServerID: uuid.New(), ZoneID: "detached.example."}
	relationships := accessTestRelationships{grants: []authz.Relationship{
		{Principal: account, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)},
		{Principal: team, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)},
	}}
	for _, target := range []authz.ZoneTarget{targets[1], targets[0], detached} {
		relationships.grants = append(relationships.grants, authz.Relationship{
			Principal: account, Relation: authz.RelationOperator, Resource: authz.Zone(environmentID, target),
		})
	}
	store := accessTestDirectoryWithAccount(sharedID).withServer(environmentID, serverID)
	store.accounts[sharedID] = db.ServiceAccountRecord{ID: sharedID, Name: "bot", Status: "disabled"}
	store.groups = map[uuid.UUID]db.GroupRecord{sharedID: {Name: "team"}}
	service, err := NewService(accessTestAuthorizer{}, relationships, store, accessTestLocker{}, accessTestZoneCatalog{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	grants, err := service.List(t.Context(), authz.User(uuid.New()), environmentID)
	if err != nil || len(grants) != 3 || store.identityReads != 1 {
		t.Fatalf("list = %+v, %v; directory reads = %d", grants, err, store.identityReads)
	}
	if len(store.serverBatches) != 1 || !slices.Equal(store.serverBatches[0], []uuid.UUID{serverID, detached.ServerID}) {
		t.Fatalf("registration reads = %v; want one batch of distinct grant servers", store.serverBatches)
	}
	if grants[0].Scope != ScopeAllZones || grants[1].Scope != ScopeSelectedZones {
		t.Fatalf("broad and scoped grants were not listed separately: %+v", grants)
	}
	for _, grant := range grants {
		if grant.Principal == team && grant.PrincipalName != "team" || grant.Principal == account && grant.PrincipalName != "bot" {
			t.Fatalf("principal name belongs to a different kind: %+v", grant)
		}
		if grant.Scope == ScopeSelectedZones && !slices.Equal(grant.ZoneTargets, targets) {
			t.Fatalf("selected targets = %+v, want %+v", grant.ZoneTargets, targets)
		}
	}
	store.parents[detached.ServerID] = uuid.New()
	if _, err := service.List(t.Context(), authz.User(uuid.New()), environmentID); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("cross-environment grant error = %v, want inconsistent store error", err)
	}
}

func TestCreateAllZonesConflictsWithExistingSelectedRole(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	principal := authz.ServiceAccount(accountID)
	relationships := &scopedAccessRelationships{zones: []authz.Relationship{{
		Principal: principal, Relation: authz.RelationOperator,
		Resource: authz.Zone(environmentID, authz.ZoneTarget{ServerID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), ZoneID: "example.org."}),
	}}}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID).withServer(environmentID, relationships.zones[0].Resource.ServerID), accessTestLocker{}, accessTestZoneCatalog{}, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if _, err := service.ChangeGrant(context.Background(), authz.User(uuid.New()), environmentID, principal, nil, new(authz.RelationOperator), ScopeAllZones, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateScoped() error = %v, want ErrConflict", err)
	}
	if len(relationships.memberships) != 0 {
		t.Fatalf("memberships after rejected create = %+v, want none", relationships.memberships)
	}
}

func TestCreateScopedRejectsZoneThatIsNotLive(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	relationships := &scopedAccessRelationships{}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{ids: []authz.ZoneTarget{{ServerID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), ZoneID: "live.example."}}}, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.ChangeGrant(context.Background(), authz.User(uuid.New()), environmentID, authz.ServiceAccount(accountID), nil, new(authz.RelationViewer), ScopeSelectedZones, []authz.ZoneTarget{{ServerID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), ZoneID: "missing.example."}})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("CreateScoped() error = %v, want invalid zone", err)
	}
	if len(relationships.zones) != 0 {
		t.Fatalf("selected grants after rejected create = %+v, want none", relationships.zones)
	}
}

func TestCreateScopedValidatesServerAndZoneTogether(t *testing.T) {
	environmentID, accountID, firstServer, secondServer := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	relationships := &scopedAccessRelationships{}
	live := authz.ZoneTarget{ServerID: firstServer, ZoneID: "opaque/zone?one"}
	var refresh grantRefreshes
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{ids: []authz.ZoneTarget{live}}, &refresh)
	if err != nil {
		t.Fatal(err)
	}
	principal := authz.ServiceAccount(accountID)
	_, err = service.ChangeGrant(context.Background(), authz.User(uuid.New()), environmentID, principal, nil, new(authz.RelationViewer), ScopeSelectedZones, []authz.ZoneTarget{{ServerID: secondServer, ZoneID: live.ZoneID}})
	if !errors.Is(err, ErrInvalid) || len(relationships.zones) != 0 {
		t.Fatalf("zone ID on wrong server accepted: %v, %+v", err, relationships.zones)
	}
	grant, err := service.ChangeGrant(context.Background(), authz.User(uuid.New()), environmentID, principal, nil, new(authz.RelationViewer), ScopeSelectedZones, []authz.ZoneTarget{live})
	if err != nil || len(grant.ZoneTargets) != 1 || grant.ZoneTargets[0] != live {
		t.Fatalf("live pair not preserved: %+v, %v", grant, err)
	}
	if refresh.calls != 1 || refresh.environment != environmentID || !slices.Equal(refresh.targets, grant.ZoneTargets) {
		t.Fatal("expected a refresh only for the granted target")
	}
}

func TestCreateScopedRejectsTargetsChangedDuringValidation(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	target := authz.ZoneTarget{ServerID: uuid.New(), ZoneID: "live.example."}
	relationships := &scopedAccessRelationships{}
	catalog := accessTestZoneCatalog{ids: []authz.ZoneTarget{target}, check: func(context.Context) (bool, error) { return false, nil }}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, catalog, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.ChangeGrant(t.Context(), authz.User(uuid.New()), environmentID, authz.ServiceAccount(accountID), nil, new(authz.RelationViewer), ScopeSelectedZones, []authz.ZoneTarget{target})
	if !errors.Is(err, ErrZoneTargetsChanged) || len(relationships.zones) != 0 {
		t.Fatalf("changed target accepted: %v, %+v", err, relationships.zones)
	}
}

func TestUpdateRoleScopedTargetsOneGrantWhenPrincipalHasMultipleRoles(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	principal := authz.ServiceAccount(accountID)
	relationships := &scopedAccessRelationships{
		memberships: []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)}},
		zones:       []authz.Relationship{{Principal: principal, Relation: authz.RelationOperator, Resource: authz.Zone(environmentID, authz.ZoneTarget{ServerID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), ZoneID: "one.example."})}},
	}
	store := accessTestDirectoryWithAccount(accountID)
	service, err := NewService(accessTestAuthorizer{}, relationships, store, accessTestLocker{}, accessTestZoneCatalog{ids: []authz.ZoneTarget{{ServerID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), ZoneID: "two.example."}}}, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	grant, err := service.ChangeGrant(context.Background(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationOperator), new(authz.RelationAdmin), ScopeSelectedZones, []authz.ZoneTarget{{ServerID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), ZoneID: "two.example."}})
	if err != nil {
		t.Fatalf("UpdateRoleScoped() error = %v", err)
	}
	if len(store.serverBatches) != 0 {
		t.Fatalf("zone validation already resolved the server, but the grant read looked it up again: %v", store.serverBatches)
	}
	if grant.Role != authz.RelationAdmin || grant.Scope != ScopeSelectedZones || !slices.Equal(grant.ZoneTargets, []authz.ZoneTarget{{ServerID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), ZoneID: "two.example."}}) {
		t.Fatalf("grant = %+v, want admin on two.example.", grant)
	}
	if len(relationships.memberships) != 1 || relationships.memberships[0].Relation != authz.RelationViewer {
		t.Fatalf("memberships = %+v, want unrelated viewer grant preserved", relationships.memberships)
	}
	if len(relationships.zones) != 1 || relationships.zones[0].Relation != authz.RelationAdmin || relationships.zones[0].Resource.ZoneID != "two.example." {
		t.Fatalf("zones = %+v, want one admin grant on two.example.", relationships.zones)
	}
}

func TestUpdateRoleScopedConvertsSelectedGrantToAllZones(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	principal := authz.ServiceAccount(accountID)
	relationships := &scopedAccessRelationships{
		zones: []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Zone(environmentID, authz.ZoneTarget{ServerID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), ZoneID: "example.org."})}},
	}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID).withServer(environmentID, relationships.zones[0].Resource.ServerID), accessTestLocker{}, accessTestZoneCatalog{}, nil)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	grant, err := service.ChangeGrant(context.Background(), authz.User(uuid.New()), environmentID, principal, new(authz.RelationViewer), new(authz.RelationViewer), ScopeAllZones, nil)
	if err != nil {
		t.Fatalf("UpdateRoleScoped() error = %v", err)
	}
	if grant.Scope != ScopeAllZones || len(grant.ZoneTargets) != 0 {
		t.Fatalf("grant = %+v, want all-zones viewer", grant)
	}
	if len(relationships.zones) != 0 || len(relationships.memberships) != 1 || relationships.memberships[0].Relation != authz.RelationViewer {
		t.Fatalf("relationships = memberships=%+v zones=%+v, want all-zones viewer", relationships.memberships, relationships.zones)
	}
}

func TestGrantMutationsRecheckActorAfterWaitingForLock(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		for _, operation := range []string{"create", "update", "delete"} {
			t.Run(operation+map[bool]string{false: " revoked", true: " disabled"}[disabled], func(t *testing.T) {
				environmentID, actorID, accountID := uuid.New(), uuid.New(), uuid.New()
				actor, principal := authz.User(actorID), authz.ServiceAccount(accountID)
				resource := authz.Environment(environmentID)
				relationships := &scopedAccessRelationships{memberships: []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: resource}}}
				status := accessTestStatus{disabled: make(map[uuid.UUID]bool)}
				checker := &accessTestAuthorizer{}
				locker := accessTestLocker{before: func() {
					if disabled {
						status.disabled[actorID] = true
					} else {
						checker.deny = true
					}
				}}
				authorizer, err := authz.NewRequestAuthorizer(checker.ResourceRole, status.AllowsBrowserPrincipal, unavailableTestCredential, nil)
				if err != nil {
					t.Fatal(err)
				}
				service, err := NewService(authorizer, relationships, &accessTestDirectory{}, locker, accessTestZoneCatalog{}, nil)
				if err != nil {
					t.Fatal(err)
				}
				switch operation {
				case "create":
					_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, nil, new(authz.RelationOperator), ScopeAllZones, nil)
				case "update":
					_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, new(authz.RelationViewer), new(authz.RelationOperator), ScopeAllZones, nil)
				case "delete":
					_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, new(authz.RelationViewer), nil, "", nil)
				}
				if !errors.Is(err, authz.ErrForbidden) {
					t.Fatalf("mutation after actor lost access = %v", err)
				}
				if len(relationships.memberships) != 1 || relationships.memberships[0].Relation != authz.RelationViewer {
					t.Fatal("revoked actor changed grants")
				}
			})
		}
	}
}

func TestGrantMutationsRejectInvalidRoleOrScope(t *testing.T) {
	for _, input := range []struct {
		name  string
		role  authz.Relation
		scope Scope
	}{
		{"unknown role", authz.Relation("unknown"), ScopeAllZones},
		{"empty role", "", ScopeAllZones},
		{"empty scope", authz.RelationViewer, ""},
	} {
		for _, operation := range []string{"create", "update"} {
			t.Run(input.name+"/"+operation, func(t *testing.T) {
				environmentID, accountID := uuid.New(), uuid.New()
				principal := authz.ServiceAccount(accountID)
				target := authz.ZoneTarget{ServerID: uuid.New(), ZoneID: "selected.example."}
				var original []authz.Relationship
				if operation == "update" {
					original = []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Zone(environmentID, target)}}
				}
				relationships := &scopedAccessRelationships{zones: slices.Clone(original)}
				service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{}, nil)
				if err != nil {
					t.Fatal(err)
				}
				actor := authz.User(uuid.New())
				if operation == "create" {
					_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, nil, new(input.role), input.scope, nil)
				} else {
					_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, new(authz.RelationViewer), new(input.role), input.scope, nil)
				}
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("invalid grant error = %v", err)
				}
				if len(relationships.memberships) != 0 || !slices.Equal(relationships.zones, original) {
					t.Fatal("invalid input created or widened access")
				}
			})
		}
	}
}

func TestGrantMutationsReadTargetIdentityOnce(t *testing.T) {
	for _, kind := range []authz.PrincipalKind{authz.PrincipalUser, authz.PrincipalServiceAccount} {
		for _, operation := range []string{"create", "update", "delete", "global administrator"} {
			for _, status := range []string{"active", "disabled", db.IdentityStatusDeleting} {
				t.Run(string(kind)+"/"+operation+"/"+status, func(t *testing.T) {
					environmentID, targetID := uuid.New(), uuid.New()
					principal := authz.Principal{Kind: kind, ID: targetID}
					directory := accessTestDirectoryWithAccount(targetID)
					directory.accounts[targetID] = db.ServiceAccountRecord{ID: targetID, Name: "bot", Status: status}
					directory.users = map[uuid.UUID]db.UserRecord{
						targetID: {ID: targetID, DisplayName: "Operator", Email: "operator@example.test", Status: status},
					}
					relationships := &scopedAccessRelationships{}
					if operation == "update" || operation == "delete" {
						relationships.memberships = []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)}}
					}
					service, err := NewService(accessTestAuthorizer{}, relationships, directory, accessTestLocker{}, accessTestZoneCatalog{}, nil)
					if err != nil {
						t.Fatal(err)
					}
					actor := authz.User(uuid.New())
					switch operation {
					case "create":
						_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, nil, new(authz.RelationOperator), ScopeAllZones, nil)
					case "update":
						_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, new(authz.RelationViewer), new(authz.RelationOperator), ScopeAllZones, nil)
					case "delete":
						_, err = service.ChangeGrant(t.Context(), actor, environmentID, principal, new(authz.RelationViewer), nil, "", nil)
					default:
						err = service.SetGlobalAdministrator(t.Context(), actor, principal, true)
					}
					var want error
					if status != "active" && operation != "delete" {
						want = ErrDisabled
					}
					if !errors.Is(err, want) {
						t.Fatalf("grant mutation = %v, want %v", err, want)
					}
					if reads := directory.identityReads; reads != 1 {
						t.Fatalf("target directory reads = %d, want 1", reads)
					}
				})
			}
		}
	}
}

func TestGrantableIdentitySearchRejectsInvalidFilters(t *testing.T) {
	directory := &accessTestDirectory{}
	service, err := NewService(accessTestAuthorizer{}, accessTestRelationships{}, directory, accessTestLocker{}, accessTestZoneCatalog{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, search := range []string{"Person\x00Name", "Person\xffName"} {
		if _, err := service.ListIdentities(t.Context(), authz.User(uuid.New()), uuid.New(), search, "", 50, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("search %q = %v, want invalid identity query", search, err)
		}
	}
	if _, err := service.ListIdentities(t.Context(), authz.User(uuid.New()), uuid.New(), "", "unknown", 50, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown principal kind = %v, want invalid identity query", err)
	}
	if directory.reads != 0 {
		t.Fatal("invalid search reached the directory")
	}
}
