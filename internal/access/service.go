// Package access coordinates global administrator and environment grants and their display metadata.
package access

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

var (
	ErrInvalid        = errors.New("invalid grant")
	ErrNotFound       = errors.New("grant not found")
	ErrConflict       = errors.New("environment grant already exists")
	ErrDisabled       = errors.New("grant principal is disabled")
	ErrDirectory      = errors.New("identity directory unavailable")
	ErrTargetsChanged = errors.New("selected targets changed during grant validation")
)

type Grant struct {
	Principal      authz.Principal
	PrincipalName  string
	PrincipalEmail string
	Role           authz.Relation
	Scope          Scope
	Targets        []authz.ResourceTarget
}

type Scope string

const (
	ScopeEnvironment   Scope = "environment"
	ScopeSelectedItems Scope = "selected_items"
)

type grantKey struct {
	principal authz.Principal
	role      authz.Relation
}

type IdentityPage struct {
	Items  []db.GrantIdentityRecord
	Total  int64
	Limit  int
	Offset int
}

type Relationships interface {
	ListGlobalAdministrators(context.Context) ([]authz.Principal, error)
	EnsureGlobalAdministrator(context.Context, authz.Principal) error
	DeleteGlobalAdministrator(context.Context, authz.Principal) error
	ChangeEnvironmentGrant(context.Context, authz.Principal, authz.Relation, authz.Relation, uuid.UUID, []authz.ResourceTarget, []authz.ResourceTarget) error
	ReadEnvironmentGrants(context.Context, uuid.UUID, authz.Principal) ([]authz.Relationship, error)
	EnsureEnvironmentOwnerRetained(context.Context, authz.Principal, uuid.UUID) error
}

type Authorizer interface {
	RequireGlobalAdministrator(context.Context, authz.Principal) error
	Authorize(context.Context, authz.Principal, authz.Relation, authz.Resource) error
}

type Store interface {
	EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error)
	ResourceParents(context.Context, []db.ParentRef) (map[db.ParentRef]uuid.UUID, error)
	GrantIdentities(context.Context, map[string][]uuid.UUID) ([]db.GrantIdentityRecord, error)
	ListGrantableIdentities(context.Context, string, string, int, int) ([]db.GrantIdentityRecord, int64, error)
}

// TargetCatalog captures domain revisions under the mutation lock.
// PrepareTargets receives an authorized environment and 1–100 validated,
// sorted, unique targets. The catalog checks domain-specific eligibility.
type TargetCatalog interface {
	PrepareTargets(context.Context, authz.Principal, authz.Relation, uuid.UUID, []authz.ResourceTarget) (TargetValidation, error)
}

// TargetValidation separates the external read from the locked revision check.
// Validate runs outside the lock. Current runs just before the grant changes.
type TargetValidation struct {
	Validate func(context.Context) (bool, error)
	Current  func(context.Context) (bool, error)
}

type ItemTracker interface {
	InvalidateUntrackedItems(context.Context, uuid.UUID, []authz.ResourceTarget)
}

type Service struct {
	authorizer    Authorizer
	relationships Relationships
	store         Store
	locker        locking.Locker
	catalog       TargetCatalog
	tracker       ItemTracker
}

func NewService(authorizer Authorizer, relationships Relationships, store Store, locker locking.Locker, catalog TargetCatalog, tracker ItemTracker) (*Service, error) {
	if authorizer == nil || relationships == nil || store == nil || locker == nil {
		return nil, ErrInvalid
	}
	return &Service{authorizer: authorizer, relationships: relationships, store: store, locker: locker, catalog: catalog, tracker: tracker}, nil
}

func (s *Service) authorizeEnvironment(ctx context.Context, actor authz.Principal, relation authz.Relation, environmentID uuid.UUID) error {
	return AuthorizeEnvironment(ctx, actor, relation, environmentID, s.authorizer.Authorize, s.store.EnvironmentByID)
}

// AuthorizeEnvironment checks access before exposing whether the environment exists.
func AuthorizeEnvironment(ctx context.Context, actor authz.Principal, role authz.Relation, id uuid.UUID,
	authorize func(context.Context, authz.Principal, authz.Relation, authz.Resource) error,
	lookup func(context.Context, uuid.UUID) (db.EnvironmentRecord, error),
) error {
	if err := authorize(ctx, actor, role, authz.Environment(id)); err != nil {
		return err
	}
	_, err := lookup(ctx, id)
	return err
}

// grantIdentities resolves distinct subjects from the OpenFGA adapter or from
// a validated mutation target.
func (s *Service) grantIdentities(ctx context.Context, principals []authz.Principal) ([]db.GrantIdentityRecord, error) {
	idsByKind := make(map[string][]uuid.UUID)
	for _, principal := range principals {
		kind := string(principal.Kind)
		idsByKind[kind] = append(idsByKind[kind], principal.ID)
	}
	rows, err := s.store.GrantIdentities(ctx, idsByKind)
	if err != nil {
		return nil, err
	}
	if len(rows) != len(principals) {
		return nil, ErrNotFound
	}
	return rows, nil
}

func (s *Service) principal(ctx context.Context, principal authz.Principal) (db.GrantIdentityRecord, error) {
	rows, err := s.grantIdentities(ctx, []authz.Principal{principal})
	if err != nil {
		return db.GrantIdentityRecord{}, err
	}
	return rows[0], nil
}

func (s *Service) List(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) ([]Grant, error) {
	if environmentID == uuid.Nil {
		return nil, ErrInvalid
	}
	if err := s.authorizeEnvironment(ctx, actor, authz.RelationViewer, environmentID); err != nil {
		return nil, err
	}
	grants, err := s.environmentGrants(ctx, environmentID, authz.Principal{}, nil)
	if err != nil {
		return nil, err
	}
	identities := make(map[authz.Principal]db.GrantIdentityRecord)
	for key := range grants {
		identities[key.principal] = db.GrantIdentityRecord{}
	}
	rows, err := s.grantIdentities(ctx, slices.Collect(maps.Keys(identities)))
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		identities[authz.Principal{Kind: authz.PrincipalKind(row.Kind), ID: row.ID}] = row
	}
	result := make([]Grant, 0, len(grants))
	for key, targets := range grants {
		display := identities[key.principal]
		slices.SortFunc(targets, authz.CompareResourceTargets)
		scope := ScopeEnvironment
		if len(targets) != 0 {
			scope = ScopeSelectedItems
		}
		result = append(result, Grant{
			Principal: key.principal, PrincipalName: display.Name, PrincipalEmail: display.Email,
			Role: key.role, Scope: scope, Targets: targets,
		})
	}
	slices.SortFunc(result, func(left, right Grant) int {
		byPrincipalAndScope := cmp.Or(
			cmp.Compare(left.PrincipalName, right.PrincipalName),
			bytes.Compare(left.Principal.ID[:], right.Principal.ID[:]),
			cmp.Compare(left.Principal.Kind, right.Principal.Kind),
			cmp.Compare(left.Scope, right.Scope),
		)
		if byPrincipalAndScope != 0 {
			return byPrincipalAndScope
		}
		if left.Scope == ScopeSelectedItems {
			if byTarget := authz.CompareResourceTargets(left.Targets[0], right.Targets[0]); byTarget != 0 {
				return byTarget
			}
		}
		return cmp.Compare(left.Role, right.Role)
	})
	return result, nil
}

func (s *Service) environmentGrants(ctx context.Context, environmentID uuid.UUID, principal authz.Principal, verified []authz.ResourceTarget, roles ...authz.Relation) (map[grantKey][]authz.ResourceTarget, error) {
	rows, err := s.relationships.ReadEnvironmentGrants(ctx, environmentID, principal)
	if err != nil {
		return nil, err
	}
	if len(roles) != 0 {
		rows = slices.DeleteFunc(rows, func(grant authz.Relationship) bool { return !slices.Contains(roles, grant.Relation) })
	}
	parents := make(map[db.ParentRef]uuid.UUID, len(verified))
	for _, target := range verified {
		parents[target.Parent] = environmentID
	}
	var unresolved []db.ParentRef
	for _, grant := range rows {
		if grant.Resource == authz.Environment(environmentID) {
			continue
		}
		if grant.Resource.Kind != authz.ResourceItem || grant.Resource.EnvironmentID != environmentID || !grant.Resource.Valid() {
			return nil, authz.ErrAuthorizationStore
		}
		if _, seen := parents[grant.Resource.Parent]; seen {
			continue
		}
		parents[grant.Resource.Parent] = uuid.Nil
		unresolved = append(unresolved, grant.Resource.Parent)
	}
	if len(unresolved) != 0 {
		resolved, err := s.store.ResourceParents(ctx, unresolved)
		if err != nil {
			return nil, errors.Join(authz.ErrAuthorizationStore, err)
		}
		maps.Copy(parents, resolved)
	}
	grants := make(map[grantKey][]authz.ResourceTarget)
	for _, grant := range rows {
		resource := grant.Resource
		scoped := resource.Kind == authz.ResourceItem
		if scoped {
			parent := parents[resource.Parent]
			if parent == uuid.Nil {
				continue // Detach has committed and tuple cleanup is pending.
			}
			if parent != environmentID {
				return nil, authz.ErrAuthorizationStore
			}
		}
		key := grantKey{grant.Principal, grant.Relation}
		targets, exists := grants[key]
		if exists && (len(targets) == 0 || !scoped) {
			return nil, authz.ErrAuthorizationStore
		}
		if scoped {
			targets = append(targets, resource.ResourceTarget)
		}
		grants[key] = targets
	}
	return grants, nil
}

// ListIdentities returns the global directory principals that an environment
// administrator can grant. The query is intentionally scoped to an
// environment authorization check and never exposes credentials or OpenFGA
// implementation details.
func (s *Service) ListIdentities(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, search string, kind authz.PrincipalKind, limit, offset int) (IdentityPage, error) {
	if environmentID == uuid.Nil || limit < 0 || limit > 100 || offset < 0 || offset > math.MaxInt32 || !utf8.ValidString(search) || strings.ContainsRune(search, '\x00') || utf8.RuneCountInString(strings.TrimSpace(search)) > 128 {
		return IdentityPage{}, ErrInvalid
	}
	switch kind {
	case "", authz.PrincipalUser, authz.PrincipalGroup, authz.PrincipalServiceAccount:
	default:
		return IdentityPage{}, ErrInvalid
	}
	if err := s.authorizeEnvironment(ctx, actor, authz.RelationAdmin, environmentID); err != nil {
		return IdentityPage{}, err
	}
	if limit == 0 {
		limit = 50
	}
	rows, total, err := s.store.ListGrantableIdentities(ctx, strings.TrimSpace(search), string(kind), limit, offset)
	if err != nil {
		return IdentityPage{}, errors.Join(ErrDirectory, err)
	}
	return IdentityPage{Items: rows, Total: total, Limit: limit, Offset: offset}, nil
}

// ChangeGrant applies an atomic role grant change. A nil role denotes an absent grant.
func (s *Service) ChangeGrant(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, principal authz.Principal, before, after *authz.Relation, scope Scope, targets []authz.ResourceTarget) (Grant, error) {
	if environmentID == uuid.Nil || !principal.ValidGrantTarget() || before == nil && after == nil ||
		before != nil && !authz.IsEnvironmentRole(*before) || after != nil && !authz.IsEnvironmentRole(*after) {
		return Grant{}, ErrInvalid
	}
	var oldRole, role authz.Relation
	if before != nil {
		oldRole = *before
	}
	if after != nil {
		role = *after
		var err error
		targets, err = normalizeScope(scope, role, targets)
		if err != nil {
			return Grant{}, err
		}
	} else if scope != "" || len(targets) != 0 {
		return Grant{}, ErrInvalid
	}
	resultRole := cmp.Or(role, oldRole)
	authorizationRole := authz.RelationAdmin
	if oldRole == authz.RelationOwner || role == authz.RelationOwner {
		authorizationRole = authz.RelationOwner
	}
	var validation TargetValidation
	if scope == ScopeSelectedItems {
		var err error
		validation, err = s.prepareTargets(ctx, actor, authorizationRole, environmentID, targets)
		if err != nil {
			return Grant{}, err
		}
		valid, err := validation.Validate(ctx)
		if err != nil {
			return Grant{}, err
		}
		if !valid {
			return Grant{}, ErrInvalid
		}
	}
	var result Grant
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizeEnvironment(lockContext, actor, authorizationRole, environmentID); err != nil {
			return err
		}
		identity, err := s.principal(lockContext, principal)
		if err != nil {
			return err
		}
		if role != "" && !identity.Active {
			return ErrDisabled
		}
		if scope == ScopeSelectedItems {
			current, err := validation.Current(lockContext)
			if err != nil {
				return err
			}
			if !current {
				return ErrTargetsChanged
			}
		}
		grants, err := s.environmentGrants(lockContext, environmentID, principal, targets, oldRole, role)
		if err != nil {
			return err
		}
		previous, exists := grants[grantKey{principal, oldRole}]
		if oldRole != "" && !exists {
			return ErrNotFound
		}
		if _, exists := grants[grantKey{principal, role}]; role != "" && role != oldRole && exists {
			return ErrConflict
		}
		if oldRole == authz.RelationOwner && role != authz.RelationOwner && identity.Active {
			if err := s.relationships.EnsureEnvironmentOwnerRetained(lockContext, principal, environmentID); err != nil {
				return err
			}
		}

		if err := s.relationships.ChangeEnvironmentGrant(lockContext, principal, oldRole, role, environmentID, previous, targets); err != nil {
			return err
		}
		result = Grant{Principal: principal, PrincipalName: identity.Name, PrincipalEmail: identity.Email, Role: resultRole, Scope: scope, Targets: targets}
		return nil
	})
	if err == nil && scope == ScopeSelectedItems && len(targets) != 0 && s.tracker != nil {
		s.tracker.InvalidateUntrackedItems(ctx, environmentID, targets)
	}
	return result, err
}

func (s *Service) prepareTargets(ctx context.Context, actor authz.Principal, role authz.Relation, env uuid.UUID, targets []authz.ResourceTarget) (TargetValidation, error) {
	var validation TargetValidation
	err := s.locker.Lock(ctx, func(ctx context.Context) error {
		if err := s.authorizeEnvironment(ctx, actor, role, env); err != nil {
			return err
		}
		// Scope normalization orders all items for each parent together.
		parents := make([]db.ParentRef, len(targets))
		for i, target := range targets {
			parents[i] = target.Parent
		}
		parents = slices.Compact(parents)
		live, err := s.store.ResourceParents(ctx, parents)
		if err != nil {
			return errors.Join(authz.ErrAuthorizationStore, err)
		}
		for _, parent := range parents {
			if live[parent] != env {
				return ErrInvalid
			}
		}
		if s.catalog == nil {
			return authz.ErrAuthorizationStore
		}
		validation, err = s.catalog.PrepareTargets(ctx, actor, role, env, targets)
		if err != nil {
			return err
		}
		if validation.Validate == nil || validation.Current == nil {
			return authz.ErrAuthorizationStore
		}
		return nil
	})
	return validation, err
}

func normalizeScope(scope Scope, role authz.Relation, targets []authz.ResourceTarget) ([]authz.ResourceTarget, error) {
	switch scope {
	case ScopeEnvironment:
		if len(targets) != 0 {
			return nil, ErrInvalid
		}
		return nil, nil
	case ScopeSelectedItems:
		if role == authz.RelationOwner || len(targets) == 0 || len(targets) > 100 {
			return nil, ErrInvalid
		}
		result := slices.Clone(targets)
		for _, target := range result {
			if !target.Valid() {
				return nil, ErrInvalid
			}
		}
		slices.SortFunc(result, authz.CompareResourceTargets)
		if len(slices.Compact(result)) != len(targets) {
			return nil, ErrInvalid
		}
		return result, nil
	default:
		return nil, ErrInvalid
	}
}
