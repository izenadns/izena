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

func unavailableTestCredential(context.Context, uuid.UUID) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

func (a accessTestAuthorizer) RequireGlobalAdministrator(ctx context.Context, actor authz.Principal) error {
	if a.actor != nil {
		*a.actor = actor
	}
	return a.Authorize(ctx, actor, authz.PermissionManageSystem, authz.System("global"))
}

func (a accessTestAuthorizer) Authorize(_ context.Context, _ authz.Principal, permission authz.Permission, _ authz.Resource) error {
	if a.deny || a.denyDelete && permission == authz.PermissionDeleteEnvironment {
		return authz.ErrForbidden
	}
	return nil
}

func (a accessTestAuthorizer) Check(context.Context, authz.Principal, authz.Relation, authz.Resource) (bool, error) {
	return !a.deny, nil
}

func (a accessTestAuthorizer) CheckZone(context.Context, authz.Principal, authz.Relation, string, authz.ZoneTarget) (bool, error) {
	return !a.deny, nil
}

type accessTestRelationships struct {
	environmentGrants map[authz.Principal]map[authz.Relation][]authz.ZoneTarget
	memberships       []authz.Relationship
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
func (accessTestRelationships) ReplaceGrant(context.Context, authz.Principal, authz.Relation, authz.Relation, string, []authz.ZoneTarget, []authz.ZoneTarget) error {
	return nil
}
func (r accessTestRelationships) ReadEnvironmentGrants(context.Context, string) (map[authz.Principal]map[authz.Relation][]authz.ZoneTarget, error) {
	return r.environmentGrants, nil
}
func (r accessTestRelationships) ListPrincipalEnvironmentMemberships(_ context.Context, principal authz.Principal, environmentID string) ([]authz.Relationship, error) {
	result := make([]authz.Relationship, 0)
	for _, relationship := range r.memberships {
		if relationship.Principal == principal && relationship.Resource == authz.Environment(environmentID) {
			result = append(result, relationship)
		}
	}
	return result, nil
}
func (r accessTestRelationships) EnsureEnvironmentOwnerRetained(context.Context, authz.Principal, string) error {
	return r.ownerRetentionErr
}
func (r accessTestRelationships) ReadPrincipalEnvironmentGrants(ctx context.Context, principal authz.Principal, environmentID string) (map[authz.Relation][]authz.ZoneTarget, error) {
	memberships, err := r.ListPrincipalEnvironmentMemberships(ctx, principal, environmentID)
	return testEnvironmentRoleGrants(memberships, nil), err
}

func (accessTestRelationships) EnsureEnvironmentGrant(context.Context, authz.Principal, authz.Relation, string, []authz.ZoneTarget) error {
	return nil
}

func (accessTestRelationships) DeleteEnvironmentGrant(context.Context, authz.Principal, authz.Relation, string, []authz.ZoneTarget) error {
	return nil
}

func testEnvironmentRoleGrants(memberships, zones []authz.Relationship) map[authz.Relation][]authz.ZoneTarget {
	grants := make(map[authz.Relation][]authz.ZoneTarget)
	for _, value := range memberships {
		grants[value.Relation] = nil
	}
	for _, value := range zones {
		grants[value.Relation] = append(grants[value.Relation], authz.ZoneTarget{ServerID: value.ServerID, ZoneID: value.ZoneID})
	}
	for _, targets := range grants {
		slices.SortFunc(targets, authz.CompareZoneTargets)
	}
	return grants
}

type accessTestDirectory struct {
	users                map[uuid.UUID]db.UserRecord
	groups               map[uuid.UUID]db.GroupRecord
	accounts             map[uuid.UUID]db.ServiceAccountRecord
	lookupErr            error
	rows                 []db.GrantableIdentityRecord
	total                int64
	err                  error
	environmentErr       error
	environmentReads     int
	userReads            int
	accountReads         int
	search, kind         string
	limit, offset, reads int
}

func (d *accessTestDirectory) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	d.environmentReads++
	return db.EnvironmentRecord{ID: id}, d.environmentErr
}

func (d *accessTestDirectory) UserByID(_ context.Context, id uuid.UUID) (db.UserRecord, error) {
	d.userReads++
	if d.lookupErr != nil {
		return db.UserRecord{}, d.lookupErr
	}
	if user, ok := d.users[id]; ok {
		return user, nil
	}
	return db.UserRecord{}, db.ErrUserNotFound
}

func (d *accessTestDirectory) GroupByID(_ context.Context, id uuid.UUID) (db.GroupRecord, error) {
	if d.lookupErr != nil {
		return db.GroupRecord{}, d.lookupErr
	}
	if record, ok := d.groups[id]; ok {
		return record, nil
	}
	return db.GroupRecord{}, db.ErrGroupNotFound
}
func (d *accessTestDirectory) GlobalServiceAccountByID(_ context.Context, id uuid.UUID) (db.ServiceAccountRecord, error) {
	d.accountReads++
	if d.lookupErr != nil {
		return db.ServiceAccountRecord{}, d.lookupErr
	}
	if account, ok := d.accounts[id]; ok {
		return account, nil
	}
	return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
}

func accessTestDirectoryWithAccount(id uuid.UUID) *accessTestDirectory {
	return &accessTestDirectory{accounts: map[uuid.UUID]db.ServiceAccountRecord{
		id: {ID: id, Name: "bot", Status: "active"},
	}}
}
func (d *accessTestDirectory) ListGrantableIdentities(_ context.Context, search, kind string, limit, offset int) ([]db.GrantableIdentityRecord, int64, error) {
	d.reads++
	d.search, d.kind, d.limit, d.offset = search, kind, limit, offset
	return d.rows, d.total, d.err
}

type accessTestStatus struct {
	disabled map[string]bool
}

func (s accessTestStatus) PrincipalEnabled(_ context.Context, principal authz.Principal) (bool, error) {
	return !s.disabled[principal.ID], nil
}

type accessTestZoneCatalog struct {
	ids []authz.ZoneTarget
	err error
}

func (c accessTestZoneCatalog) ZoneTargetsExist(_ context.Context, _ uuid.UUID, targets []authz.ZoneTarget) (bool, error) {
	if c.err != nil {
		return false, c.err
	}
	for _, target := range targets {
		if !slices.Contains(c.ids, target) {
			return false, nil
		}
	}
	return true, nil
}

func TestDeleteOwnerRequiresEnvironmentDeletePermission(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	relationships := accessTestRelationships{memberships: []authz.Relationship{{
		Principal: authz.ServiceAccount(accountID.String()), Relation: authz.RelationOwner, Resource: authz.Environment(environmentID.String()),
	}}}
	service, err := NewService(accessTestAuthorizer{denyDelete: true}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.DeleteRole(context.Background(), authz.User(uuid.NewString()), environmentID, authz.ServiceAccount(accountID.String()), authz.RelationOwner)
	if !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("DeleteRole() error = %v, want forbidden", err)
	}
	principal := authz.ServiceAccount(accountID.String())
	if _, err := service.CreateScoped(t.Context(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationOwner, ScopeAllZones, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("owner creation error = %v", err)
	}
	if _, err := service.UpdateRoleScoped(t.Context(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationViewer, authz.RelationOwner, ScopeAllZones, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("owner promotion error = %v", err)
	}
	service.authorizer = accessTestAuthorizer{}
	relationships.ownerRetentionErr = authz.ErrLastOwner
	service.relationships = relationships
	if _, err := service.DeleteRole(t.Context(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationOwner); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatalf("last owner deletion error = %v", err)
	}
	if _, err := service.UpdateRoleScoped(t.Context(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationOwner, authz.RelationViewer, ScopeAllZones, nil); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatalf("last owner demotion error = %v", err)
	}
}

func TestUpdateEmptyOwnerGroupRequiresOwnerAuthority(t *testing.T) {
	environmentID, groupID := uuid.New(), uuid.New()
	relationships := accessTestRelationships{memberships: []authz.Relationship{{
		Principal: authz.Group(groupID.String()), Relation: authz.RelationOwner, Resource: authz.Environment(environmentID.String()),
	}}}
	directory := &accessTestDirectory{groups: map[uuid.UUID]db.GroupRecord{groupID: {ID: groupID, Name: "empty"}}}
	service, err := NewService(accessTestAuthorizer{denyDelete: true}, relationships, directory, accessTestLocker{}, accessTestZoneCatalog{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if _, err := service.UpdateRoleScoped(t.Context(), authz.User(uuid.NewString()), environmentID, authz.Group(groupID.String()), authz.RelationOwner, authz.RelationViewer, ScopeAllZones, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("admin downgraded an owner grant: %v", err)
	}
	service.authorizer = accessTestAuthorizer{}
	if _, err := service.UpdateRoleScoped(context.Background(), authz.User(uuid.NewString()), environmentID, authz.Group(groupID.String()), authz.RelationOwner, authz.RelationViewer, ScopeAllZones, nil); err != nil {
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
		rows:  []db.GrantableIdentityRecord{{ID: identityID, Kind: "user", Name: "Admin", Email: "admin@example.test"}},
		total: 1201,
	}
	service, err := NewService(accessTestAuthorizer{}, accessTestRelationships{}, directory, accessTestLocker{}, accessTestZoneCatalog{})
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.ListIdentities(t.Context(), authz.User(uuid.NewString()), uuid.New(), " admin ", authz.PrincipalUser, 0, 1200)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1201 || page.Limit != 50 || page.Offset != 1200 || len(page.Items) != 1 || page.Items[0].Principal != authz.User(identityID.String()) || page.Items[0].Email != "admin@example.test" {
		t.Fatalf("directory page = %+v", page)
	}
	if directory.search != "admin" || directory.kind != "user" || directory.limit != 50 || directory.offset != 1200 {
		t.Fatalf("directory request = %q/%q/%d/%d", directory.search, directory.kind, directory.limit, directory.offset)
	}
	service.authorizer = accessTestAuthorizer{deny: true}
	if _, err := service.ListIdentities(t.Context(), authz.User(uuid.NewString()), uuid.New(), "", "", 50, 0); !errors.Is(err, authz.ErrForbidden) {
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

func (r failingScopeReplacement) ReplaceGrant(context.Context, authz.Principal, authz.Relation, authz.Relation, string, []authz.ZoneTarget, []authz.ZoneTarget) error {
	return r.err
}

type failingPrincipalZoneGrantListing struct {
	*scopedAccessRelationships
	err error
}

func (r failingPrincipalZoneGrantListing) ReadPrincipalEnvironmentGrants(context.Context, authz.Principal, string) (map[authz.Relation][]authz.ZoneTarget, error) {
	return nil, r.err
}

func TestScopeReplacementFailurePreservesExistingGrant(t *testing.T) {
	for _, scope := range []Scope{ScopeAllZones, ScopeSelectedZones} {
		t.Run(string(scope), func(t *testing.T) {
			environmentID, accountID := uuid.New(), uuid.New()
			principal := authz.ServiceAccount(accountID.String())
			target := authz.ZoneTarget{ServerID: uuid.NewString(), ZoneID: "example.org."}
			original := authz.Relationship{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID.String())}
			relationships := &scopedAccessRelationships{}
			var targets []authz.ZoneTarget
			if scope == ScopeSelectedZones {
				relationships.memberships = []authz.Relationship{original}
				targets = []authz.ZoneTarget{target}
			} else {
				original.Resource = authz.Zone(environmentID.String(), target)
				original.EnvironmentID, original.ServerID, original.ZoneID = environmentID.String(), target.ServerID, target.ZoneID
				relationships.zones = []authz.Relationship{original}
			}
			unavailable := errors.New("authorization write unavailable")
			service, err := NewService(accessTestAuthorizer{}, failingScopeReplacement{relationships, unavailable}, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{ids: []authz.ZoneTarget{target}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.UpdateRoleScoped(t.Context(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationViewer, authz.RelationViewer, scope, targets)
			if !errors.Is(err, unavailable) {
				t.Fatalf("replacement error = %v, want unavailable", err)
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
	principal := authz.ServiceAccount(accountID.String())
	original := authz.Relationship{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID.String())}
	relationships := &scopedAccessRelationships{memberships: []authz.Relationship{original}}
	unavailable := errors.New("authorization read unavailable")
	service, err := NewService(accessTestAuthorizer{}, failingPrincipalZoneGrantListing{relationships, unavailable}, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.DeleteRole(t.Context(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationViewer); !errors.Is(err, unavailable) {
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

func (r *scopedAccessRelationships) ListPrincipalEnvironmentMemberships(_ context.Context, principal authz.Principal, environmentID string) ([]authz.Relationship, error) {
	result := make([]authz.Relationship, 0)
	for _, item := range r.memberships {
		if item.Principal == principal && item.Resource == authz.Environment(environmentID) {
			result = append(result, item)
		}
	}
	return result, nil
}

func (r *scopedAccessRelationships) EnsureZone(_ context.Context, principal authz.Principal, relation authz.Relation, environmentID string, zoneID authz.ZoneTarget) error {
	for _, item := range r.zones {
		if item.Principal == principal && item.Relation == relation && item.EnvironmentID == environmentID && item.ServerID == zoneID.ServerID && item.ZoneID == zoneID.ZoneID {
			return nil
		}
	}
	r.zones = append(r.zones, authz.Relationship{Principal: principal, Relation: relation, Resource: authz.Zone(environmentID, zoneID), EnvironmentID: environmentID, ServerID: zoneID.ServerID, ZoneID: zoneID.ZoneID})
	return nil
}

func (r *scopedAccessRelationships) EnsureZones(ctx context.Context, principal authz.Principal, relation authz.Relation, environmentID string, zoneIDs []authz.ZoneTarget) error {
	for _, zoneID := range zoneIDs {
		if err := r.EnsureZone(ctx, principal, relation, environmentID, zoneID); err != nil {
			return err
		}
	}
	return nil
}

func (r *scopedAccessRelationships) DeleteZone(_ context.Context, principal authz.Principal, relation authz.Relation, environmentID string, zoneID authz.ZoneTarget) error {
	filtered := r.zones[:0]
	for _, item := range r.zones {
		if item.Principal == principal && item.Relation == relation && item.EnvironmentID == environmentID && item.ServerID == zoneID.ServerID && item.ZoneID == zoneID.ZoneID {
			continue
		}
		filtered = append(filtered, item)
	}
	r.zones = filtered
	return nil
}

func (r *scopedAccessRelationships) DeleteZones(ctx context.Context, principal authz.Principal, relation authz.Relation, environmentID string, zoneIDs []authz.ZoneTarget) error {
	for _, zoneID := range zoneIDs {
		if err := r.DeleteZone(ctx, principal, relation, environmentID, zoneID); err != nil {
			return err
		}
	}
	return nil
}

func (r *scopedAccessRelationships) ReplaceGrant(ctx context.Context, principal authz.Principal, oldRelation, newRelation authz.Relation, environmentID string, oldZoneTargets, newZoneTargets []authz.ZoneTarget) error {
	resource := authz.Environment(environmentID)
	if len(oldZoneTargets) == 0 {
		if err := r.Delete(ctx, principal, oldRelation, resource); err != nil {
			return err
		}
	} else if err := r.DeleteZones(ctx, principal, oldRelation, environmentID, oldZoneTargets); err != nil {
		return err
	}
	if len(newZoneTargets) == 0 {
		return r.Ensure(ctx, principal, newRelation, resource)
	}
	return r.EnsureZones(ctx, principal, newRelation, environmentID, newZoneTargets)
}

func (*scopedAccessRelationships) ReadEnvironmentGrants(context.Context, string) (map[authz.Principal]map[authz.Relation][]authz.ZoneTarget, error) {
	return nil, authz.ErrAuthorizationStore
}

func (r *scopedAccessRelationships) ListPrincipalZoneGrants(_ context.Context, principal authz.Principal, environmentID string) ([]authz.Relationship, error) {
	result := make([]authz.Relationship, 0)
	for _, grant := range r.zones {
		if grant.Principal == principal && grant.EnvironmentID == environmentID {
			result = append(result, grant)
		}
	}
	return result, nil
}

func (r *scopedAccessRelationships) ReadPrincipalEnvironmentGrants(ctx context.Context, principal authz.Principal, environmentID string) (map[authz.Relation][]authz.ZoneTarget, error) {
	memberships, err := r.ListPrincipalEnvironmentMemberships(ctx, principal, environmentID)
	if err != nil {
		return nil, err
	}
	zones, err := r.ListPrincipalZoneGrants(ctx, principal, environmentID)
	return testEnvironmentRoleGrants(memberships, zones), err
}

func (r *scopedAccessRelationships) EnsureEnvironmentGrant(ctx context.Context, principal authz.Principal, role authz.Relation, environmentID string, targets []authz.ZoneTarget) error {
	if len(targets) == 0 {
		return r.Ensure(ctx, principal, role, authz.Environment(environmentID))
	}
	return r.EnsureZones(ctx, principal, role, environmentID, targets)
}

func (r *scopedAccessRelationships) DeleteEnvironmentGrant(ctx context.Context, principal authz.Principal, role authz.Relation, environmentID string, targets []authz.ZoneTarget) error {
	if len(targets) == 0 {
		return r.Delete(ctx, principal, role, authz.Environment(environmentID))
	}
	return r.DeleteZones(ctx, principal, role, environmentID, targets)
}

func TestGrantMutationsDoNotReadOtherPrincipalsZoneGrants(t *testing.T) {
	for _, operation := range []string{"create", "update", "delete"} {
		t.Run(operation, func(t *testing.T) {
			environmentID, accountID := uuid.New(), uuid.New()
			principal := authz.ServiceAccount(accountID.String())
			target := authz.ZoneTarget{ServerID: uuid.NewString(), ZoneID: "selected.example."}
			unchanged := []authz.Relationship{
				{Principal: authz.Group(uuid.NewString()), Relation: authz.RelationViewer, Resource: authz.Zone(environmentID.String(), target), EnvironmentID: environmentID.String(), ServerID: target.ServerID, ZoneID: target.ZoneID},
				{Principal: principal, Relation: authz.RelationOperator, Resource: authz.Zone("other", target), EnvironmentID: "other", ServerID: target.ServerID, ZoneID: target.ZoneID},
			}
			relationships := &scopedAccessRelationships{zones: slices.Clone(unchanged)}
			if operation != "create" {
				if err := relationships.EnsureZone(t.Context(), principal, authz.RelationViewer, environmentID.String(), target); err != nil {
					t.Fatal(err)
				}
			}
			service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{ids: []authz.ZoneTarget{target}})
			if err != nil {
				t.Fatal(err)
			}
			switch operation {
			case "create":
				_, err = service.CreateScoped(t.Context(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationViewer, ScopeSelectedZones, []authz.ZoneTarget{target})
			case "update":
				_, err = service.UpdateRoleScoped(t.Context(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationViewer, authz.RelationOperator, ScopeSelectedZones, []authz.ZoneTarget{target})
			case "delete":
				_, err = service.DeleteRole(t.Context(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationViewer)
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
				expected = append(expected, authz.Relationship{Principal: principal, Relation: relation, Resource: authz.Zone(environmentID.String(), target), EnvironmentID: environmentID.String(), ServerID: target.ServerID, ZoneID: target.ZoneID})
			}
			if !slices.Equal(relationships.zones, expected) {
				t.Fatalf("zone grants = %+v, want %+v", relationships.zones, expected)
			}
		})
	}
}

func TestCreateGrantChecksEnvironmentAfterAuthorizationAndInsideLock(t *testing.T) {
	environmentID := uuid.New()
	actor, principal := authz.User(uuid.NewString()), authz.ServiceAccount(uuid.NewString())
	relationships := &scopedAccessRelationships{}
	store := &accessTestDirectory{}
	locker := accessTestLocker{before: func() { store.environmentErr = db.ErrEnvironmentNotFound }}
	service, err := NewService(accessTestAuthorizer{deny: true}, relationships, store, locker, accessTestZoneCatalog{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateScoped(t.Context(), actor, environmentID, principal, authz.RelationOwner, ScopeAllZones, nil); !errors.Is(err, authz.ErrForbidden) || store.environmentReads != 0 {
		t.Fatalf("denied create = %v, environment reads = %d", err, store.environmentReads)
	}
	store.environmentErr = nil
	service.authorizer = accessTestAuthorizer{}
	if _, err := service.CreateScoped(t.Context(), actor, environmentID, principal, authz.RelationOwner, ScopeAllZones, nil); !errors.Is(err, environment.ErrEnvironmentNotFound) {
		t.Fatalf("create after environment deletion = %v, want environment not found", err)
	}
	if len(relationships.memberships) != 0 || store.accountReads != 0 {
		t.Fatalf("missing environment caused a grant write or principal lookup")
	}
}

func TestListResolvesEachPrincipalOnceAcrossGrantScopes(t *testing.T) {
	environmentID, sharedID, serverID := uuid.New(), uuid.New(), uuid.NewString()
	account, team := authz.ServiceAccount(sharedID.String()), authz.Group(sharedID.String())
	targets := []authz.ZoneTarget{{ServerID: serverID, ZoneID: "a.example."}, {ServerID: serverID, ZoneID: "z.example."}}
	relationships := accessTestRelationships{environmentGrants: map[authz.Principal]map[authz.Relation][]authz.ZoneTarget{
		account: {authz.RelationViewer: nil, authz.RelationOperator: targets},
		team:    {authz.RelationViewer: nil},
	}}
	store := accessTestDirectoryWithAccount(sharedID)
	store.accounts[sharedID] = db.ServiceAccountRecord{ID: sharedID, Name: "bot", Status: "disabled"}
	store.groups = map[uuid.UUID]db.GroupRecord{sharedID: {Name: "team"}}
	service, err := NewService(accessTestAuthorizer{}, relationships, store, accessTestLocker{}, accessTestZoneCatalog{})
	if err != nil {
		t.Fatal(err)
	}
	grants, err := service.List(t.Context(), authz.User(uuid.NewString()), environmentID)
	if err != nil || len(grants) != 3 || store.accountReads != 1 {
		t.Fatalf("list = %+v, %v; account reads = %d", grants, err, store.accountReads)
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
}

func TestCreateAllZonesConflictsWithExistingSelectedRole(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	principal := authz.ServiceAccount(accountID.String())
	relationships := &scopedAccessRelationships{zones: []authz.Relationship{{
		Principal: principal, Relation: authz.RelationOperator,
		Resource: authz.Zone(environmentID.String(), authz.ZoneTarget{ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "example.org."}), EnvironmentID: environmentID.String(), ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "example.org.",
	}}}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if _, err := service.CreateScoped(context.Background(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationOperator, ScopeAllZones, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateScoped() error = %v, want ErrConflict", err)
	}
	if len(relationships.memberships) != 0 {
		t.Fatalf("memberships after rejected create = %+v, want none", relationships.memberships)
	}
}

func TestCreateScopedRejectsZoneThatIsNotLive(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	relationships := &scopedAccessRelationships{}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{ids: []authz.ZoneTarget{{ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "live.example."}}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.CreateScoped(context.Background(), authz.User(uuid.NewString()), environmentID, authz.ServiceAccount(accountID.String()), authz.RelationViewer, ScopeSelectedZones, []authz.ZoneTarget{{ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "missing.example."}})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("CreateScoped() error = %v, want invalid zone", err)
	}
	if len(relationships.zones) != 0 {
		t.Fatalf("selected grants after rejected create = %+v, want none", relationships.zones)
	}
}

func TestCreateScopedValidatesServerAndZoneTogether(t *testing.T) {
	environmentID, accountID, firstServer, secondServer := uuid.New(), uuid.New(), uuid.NewString(), uuid.NewString()
	relationships := &scopedAccessRelationships{}
	live := authz.ZoneTarget{ServerID: firstServer, ZoneID: "opaque/zone?one"}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{ids: []authz.ZoneTarget{live}})
	if err != nil {
		t.Fatal(err)
	}
	principal := authz.ServiceAccount(accountID.String())
	_, err = service.CreateScoped(context.Background(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationViewer, ScopeSelectedZones, []authz.ZoneTarget{{ServerID: secondServer, ZoneID: live.ZoneID}})
	if !errors.Is(err, ErrInvalid) || len(relationships.zones) != 0 {
		t.Fatalf("zone ID on wrong server accepted: %v, %+v", err, relationships.zones)
	}
	grant, err := service.CreateScoped(context.Background(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationViewer, ScopeSelectedZones, []authz.ZoneTarget{live})
	if err != nil || len(grant.ZoneTargets) != 1 || grant.ZoneTargets[0] != live {
		t.Fatalf("live pair not preserved: %+v, %v", grant, err)
	}
}

func TestUpdateRoleScopedTargetsOneGrantWhenPrincipalHasMultipleRoles(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	principal := authz.ServiceAccount(accountID.String())
	relationships := &scopedAccessRelationships{
		memberships: []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID.String())}},
		zones:       []authz.Relationship{{Principal: principal, Relation: authz.RelationOperator, Resource: authz.Zone(environmentID.String(), authz.ZoneTarget{ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "one.example."}), EnvironmentID: environmentID.String(), ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "one.example."}},
	}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{ids: []authz.ZoneTarget{{ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "two.example."}}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	grant, err := service.UpdateRoleScoped(context.Background(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationOperator, authz.RelationAdmin, ScopeSelectedZones, []authz.ZoneTarget{{ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "two.example."}})
	if err != nil {
		t.Fatalf("UpdateRoleScoped() error = %v", err)
	}
	if grant.Role != authz.RelationAdmin || grant.Scope != ScopeSelectedZones || !slices.Equal(grant.ZoneTargets, []authz.ZoneTarget{{ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "two.example."}}) {
		t.Fatalf("grant = %+v, want admin on two.example.", grant)
	}
	if len(relationships.memberships) != 1 || relationships.memberships[0].Relation != authz.RelationViewer {
		t.Fatalf("memberships = %+v, want unrelated viewer grant preserved", relationships.memberships)
	}
	if len(relationships.zones) != 1 || relationships.zones[0].Relation != authz.RelationAdmin || relationships.zones[0].ZoneID != "two.example." {
		t.Fatalf("zones = %+v, want one admin grant on two.example.", relationships.zones)
	}
}

func TestUpdateRoleScopedConvertsSelectedGrantToAllZones(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	principal := authz.ServiceAccount(accountID.String())
	relationships := &scopedAccessRelationships{
		zones: []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Zone(environmentID.String(), authz.ZoneTarget{ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "example.org."}), EnvironmentID: environmentID.String(), ServerID: "11111111-1111-4111-8111-111111111111", ZoneID: "example.org."}},
	}
	service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	grant, err := service.UpdateRoleScoped(context.Background(), authz.User(uuid.NewString()), environmentID, principal, authz.RelationViewer, authz.RelationViewer, ScopeAllZones, nil)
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
				environmentID, actorID, accountID := uuid.New(), uuid.NewString(), uuid.NewString()
				actor, principal := authz.User(actorID), authz.ServiceAccount(accountID)
				resource := authz.Environment(environmentID.String())
				relationships := &scopedAccessRelationships{memberships: []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: resource}}}
				status := accessTestStatus{disabled: make(map[string]bool)}
				checker := &accessTestAuthorizer{}
				locker := accessTestLocker{before: func() {
					if disabled {
						status.disabled[actorID] = true
					} else {
						checker.deny = true
					}
				}}
				authorizer, err := authz.NewRequestAuthorizer(checker, status, unavailableTestCredential, nil)
				if err != nil {
					t.Fatal(err)
				}
				service, err := NewService(authorizer, relationships, &accessTestDirectory{}, locker, accessTestZoneCatalog{})
				if err != nil {
					t.Fatal(err)
				}
				switch operation {
				case "create":
					_, err = service.CreateScoped(t.Context(), actor, environmentID, principal, authz.RelationOperator, ScopeAllZones, nil)
				case "update":
					_, err = service.UpdateRoleScoped(t.Context(), actor, environmentID, principal, authz.RelationViewer, authz.RelationOperator, ScopeAllZones, nil)
				case "delete":
					_, err = service.DeleteRole(t.Context(), actor, environmentID, principal, authz.RelationViewer)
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
		{"empty scope", authz.RelationViewer, ""},
	} {
		for _, operation := range []string{"create", "update"} {
			t.Run(input.name+"/"+operation, func(t *testing.T) {
				environmentID, accountID := uuid.New(), uuid.New()
				principal := authz.ServiceAccount(accountID.String())
				target := authz.ZoneTarget{ServerID: uuid.NewString(), ZoneID: "selected.example."}
				var original []authz.Relationship
				if operation == "update" {
					original = []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Zone(environmentID.String(), target), EnvironmentID: environmentID.String(), ServerID: target.ServerID, ZoneID: target.ZoneID}}
				}
				relationships := &scopedAccessRelationships{zones: slices.Clone(original)}
				service, err := NewService(accessTestAuthorizer{}, relationships, accessTestDirectoryWithAccount(accountID), accessTestLocker{}, accessTestZoneCatalog{})
				if err != nil {
					t.Fatal(err)
				}
				actor := authz.User(uuid.NewString())
				if operation == "create" {
					_, err = service.CreateScoped(t.Context(), actor, environmentID, principal, input.role, input.scope, nil)
				} else {
					_, err = service.UpdateRoleScoped(t.Context(), actor, environmentID, principal, authz.RelationViewer, input.role, input.scope, nil)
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
		for _, operation := range []string{"create", "update", "global administrator"} {
			for _, status := range []string{"active", "disabled", db.IdentityStatusDeleting} {
				t.Run(string(kind)+"/"+operation+"/"+status, func(t *testing.T) {
					environmentID, targetID := uuid.New(), uuid.New()
					principal := authz.Principal{Kind: kind, ID: targetID.String()}
					directory := accessTestDirectoryWithAccount(targetID)
					directory.accounts[targetID] = db.ServiceAccountRecord{ID: targetID, Name: "bot", Status: status}
					directory.users = map[uuid.UUID]db.UserRecord{
						targetID: {ID: targetID, DisplayName: "Operator", Email: "operator@example.test", Status: status},
					}
					relationships := &scopedAccessRelationships{}
					if operation == "update" {
						relationships.memberships = []authz.Relationship{{Principal: principal, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID.String())}}
					}
					service, err := NewService(accessTestAuthorizer{}, relationships, directory, accessTestLocker{}, accessTestZoneCatalog{})
					if err != nil {
						t.Fatal(err)
					}
					actor := authz.User(uuid.NewString())
					switch operation {
					case "create":
						_, err = service.CreateScoped(t.Context(), actor, environmentID, principal, authz.RelationOperator, ScopeAllZones, nil)
					case "update":
						_, err = service.UpdateRoleScoped(t.Context(), actor, environmentID, principal, authz.RelationViewer, authz.RelationOperator, ScopeAllZones, nil)
					default:
						err = service.GrantGlobalAdministrator(t.Context(), actor, principal)
					}
					var want error
					if status != "active" {
						want = ErrDisabled
					}
					if !errors.Is(err, want) {
						t.Fatalf("grant mutation = %v, want %v", err, want)
					}
					if reads := directory.userReads + directory.accountReads; reads != 1 {
						t.Fatalf("target directory reads = %d, want 1", reads)
					}
				})
			}
		}
	}
}

func TestGrantableIdentitySearchRejectsInvalidFilters(t *testing.T) {
	directory := &accessTestDirectory{}
	service, err := NewService(accessTestAuthorizer{}, accessTestRelationships{}, directory, accessTestLocker{}, accessTestZoneCatalog{})
	if err != nil {
		t.Fatal(err)
	}
	for _, search := range []string{"Person\x00Name", "Person\xffName"} {
		if _, err := service.ListIdentities(t.Context(), authz.User(uuid.NewString()), uuid.New(), search, "", 50, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("search %q = %v, want invalid identity query", search, err)
		}
	}
	if _, err := service.ListIdentities(t.Context(), authz.User(uuid.NewString()), uuid.New(), "", "unknown", 50, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown principal kind = %v, want invalid identity query", err)
	}
	if directory.reads != 0 {
		t.Fatal("invalid search reached the directory")
	}
}

func (a accessTestAuthorizer) EffectiveZoneRole(context.Context, authz.Principal, string, authz.ZoneTarget) (authz.Relation, error) {
	return "", nil
}
