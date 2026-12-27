package access

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

type accessTestAuthorizer struct {
	denyDelete bool
	deny       bool
	actor      *authz.Principal
}

func unavailableTestCredential(context.Context, uuid.UUID, bool) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

func (a accessTestAuthorizer) RequireGlobalAdministrator(_ context.Context, actor authz.Principal) error {
	if a.actor != nil {
		*a.actor = actor
	}
	if a.deny {
		return authz.ErrForbidden
	}
	return nil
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
	admins                      []authz.Principal
	adminWrites                 int
	adminErr                    error
	grants                      []authz.Relationship
	ownerRetentionErr           error
	grantWrites                 int
	grantReadErr, grantWriteErr error
	readPrincipal               authz.Principal
}

func (r *accessTestRelationships) ListGlobalAdministrators(context.Context) ([]authz.Principal, error) {
	return r.admins, nil
}

func (r *accessTestRelationships) EnsureGlobalAdministrator(context.Context, authz.Principal) error {
	r.adminWrites++
	return r.adminErr
}

func (r *accessTestRelationships) DeleteGlobalAdministrator(context.Context, authz.Principal) error {
	r.adminWrites++
	return r.adminErr
}

func (r *accessTestRelationships) ChangeEnvironmentGrant(_ context.Context, principal authz.Principal, before, after authz.Relation, env uuid.UUID, oldTargets, targets []authz.ResourceTarget) error {
	r.grantWrites++
	if r.grantWriteErr != nil {
		return r.grantWriteErr
	}
	r.grants = slices.DeleteFunc(r.grants, func(g authz.Relationship) bool {
		if g.Principal != principal || g.Relation != before || g.Resource.EnvironmentID != env {
			return false
		}
		if len(oldTargets) == 0 {
			return g.Resource == authz.Environment(env)
		}
		return slices.Contains(oldTargets, g.Resource.ResourceTarget)
	})
	if after != "" && len(targets) == 0 {
		r.grants = append(r.grants, authz.Relationship{Principal: principal, Relation: after, Resource: authz.Environment(env)})
	}
	for _, target := range targets {
		r.grants = append(r.grants, authz.Relationship{Principal: principal, Relation: after, Resource: authz.Item(env, target)})
	}
	return nil
}

func (r *accessTestRelationships) ReadEnvironmentGrants(_ context.Context, environmentID uuid.UUID, principal authz.Principal) ([]authz.Relationship, error) {
	r.readPrincipal = principal
	var grants []authz.Relationship
	for _, row := range r.grants {
		if row.Resource.EnvironmentID == environmentID && (principal == (authz.Principal{}) || row.Principal == principal) {
			grants = append(grants, row)
		}
	}
	return grants, r.grantReadErr
}

func (r *accessTestRelationships) EnsureEnvironmentOwnerRetained(context.Context, authz.Principal, uuid.UUID) error {
	return r.ownerRetentionErr
}

type accessTestDirectory struct {
	entries              []db.GrantIdentityRecord
	total                int64
	err                  error
	environmentErr       error
	environmentReads     int
	identityReads        int
	search, kind         string
	limit, offset, reads int
	parents              map[db.ParentRef]uuid.UUID
	parentBatches        [][]db.ParentRef
}

func (d *accessTestDirectory) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	d.environmentReads++
	return db.EnvironmentRecord{ID: id}, d.environmentErr
}

func (d *accessTestDirectory) ResourceParents(_ context.Context, ids []db.ParentRef) (map[db.ParentRef]uuid.UUID, error) {
	d.parentBatches = append(d.parentBatches, slices.Clone(ids))
	parents := make(map[db.ParentRef]uuid.UUID)
	for _, id := range ids {
		if parent, ok := d.parents[id]; ok {
			parents[id] = parent
		}
	}
	return parents, nil
}

func (d *accessTestDirectory) GrantIdentities(_ context.Context, ids map[string][]uuid.UUID) ([]db.GrantIdentityRecord, error) {
	d.identityReads++
	if d.err != nil {
		return nil, d.err
	}
	var result []db.GrantIdentityRecord
	for _, entry := range d.entries {
		if slices.Contains(ids[entry.Kind], entry.ID) {
			result = append(result, entry)
		}
	}
	return result, nil
}

func accessTestDirectoryWithAccount(id uuid.UUID) *accessTestDirectory {
	return &accessTestDirectory{entries: []db.GrantIdentityRecord{
		{ID: id, Kind: "service_account", Name: "bot", Active: true},
	}}
}

func (d *accessTestDirectory) withParent(environmentID uuid.UUID, parent db.ParentRef) *accessTestDirectory {
	d.parents = map[db.ParentRef]uuid.UUID{parent: environmentID}
	return d
}

func (d *accessTestDirectory) ListGrantableIdentities(_ context.Context, search, kind string, limit, offset int) ([]db.GrantIdentityRecord, int64, error) {
	d.reads++
	d.search, d.kind, d.limit, d.offset = search, kind, limit, offset
	return d.entries, d.total, d.err
}

type accessTestStatus struct {
	disabled map[uuid.UUID]bool
}

func (s accessTestStatus) AllowsBrowserPrincipal(_ context.Context, principal authz.Principal) bool {
	return !s.disabled[principal.ID]
}

func testParent(id uuid.UUID) db.ParentRef {
	return db.ParentRef{Kind: "catalog", ID: id}
}

type accessTestTargetCatalog struct {
	ids   []authz.ResourceTarget
	err   error
	check func(context.Context) (bool, error)
}

func (c accessTestTargetCatalog) PrepareTargets(ctx context.Context, _ authz.Principal, _ authz.Relation, _ uuid.UUID, targets []authz.ResourceTarget) (TargetValidation, error) {
	if !locking.MutationLockHeld(ctx) {
		return TargetValidation{}, errors.New("unlocked target preparation")
	}
	if c.err != nil {
		return TargetValidation{}, c.err
	}
	if c.check == nil {
		c.check = func(context.Context) (bool, error) { return true, nil }
	}
	return TargetValidation{
		Validate: func(ctx context.Context) (bool, error) {
			if locking.MutationLockHeld(ctx) {
				return false, errors.New("external validation holds mutation lock")
			}
			for _, target := range targets {
				if !slices.Contains(c.ids, target) {
					return false, nil
				}
			}
			return true, nil
		},
		Current: func(ctx context.Context) (bool, error) {
			if !locking.MutationLockHeld(ctx) {
				return false, errors.New("unlocked revision check")
			}
			return c.check(ctx)
		},
	}, nil
}

type accessTestLocker struct{ before func() }

func (l accessTestLocker) Lock(ctx context.Context, operation func(context.Context) error) error {
	if l.before != nil {
		l.before()
	}
	return operation(locking.WithMutationLock(ctx))
}
