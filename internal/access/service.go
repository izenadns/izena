// Package access owns global administrator and environment grants. Identity records remain in
// their global directories; this package only coordinates OpenFGA role tuples
// and resolves display metadata for the API.
package access

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/locking"
)

var (
	ErrInvalid   = errors.New("invalid environment grant")
	ErrNotFound  = errors.New("environment grant not found")
	ErrConflict  = errors.New("environment grant already exists")
	ErrDisabled  = errors.New("grant principal is disabled")
	ErrDirectory = errors.New("identity directory unavailable")
)

type Grant struct {
	Principal      authz.Principal
	PrincipalName  string
	PrincipalEmail string
	Role           authz.Relation
	Scope          Scope
	ZoneTargets    []authz.ZoneTarget
}

type Scope string

const (
	ScopeAllZones      Scope = "all_zones"
	ScopeSelectedZones Scope = "selected_zones"
)

// Identity is a global directory principal with its display metadata.
type Identity struct {
	Principal authz.Principal
	Name      string
	Email     string
}

type directoryIdentity struct {
	Name   string
	Email  string
	active bool
}

type IdentityPage struct {
	Items  []Identity
	Total  int64
	Limit  int
	Offset int
}

type Relationships interface {
	ListGlobalAdministrators(context.Context) ([]authz.Principal, error)
	EnsureGlobalAdministrator(context.Context, authz.Principal) error
	DeleteGlobalAdministrator(context.Context, authz.Principal) error
	ReadPrincipalEnvironmentGrants(context.Context, authz.Principal, string) (map[authz.Relation][]authz.ZoneTarget, error)
	EnsureEnvironmentGrant(context.Context, authz.Principal, authz.Relation, string, []authz.ZoneTarget) error
	DeleteEnvironmentGrant(context.Context, authz.Principal, authz.Relation, string, []authz.ZoneTarget) error
	ReplaceGrant(context.Context, authz.Principal, authz.Relation, authz.Relation, string, []authz.ZoneTarget, []authz.ZoneTarget) error
	ReadEnvironmentGrants(context.Context, string) (map[authz.Principal]map[authz.Relation][]authz.ZoneTarget, error)
	EnsureEnvironmentOwnerRetained(context.Context, authz.Principal, string) error
}

type Authorizer interface {
	RequireGlobalAdministrator(context.Context, authz.Principal) error
	Authorize(context.Context, authz.Principal, authz.Permission, authz.Resource) error
}

type Store interface {
	EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error)
	UserByID(context.Context, uuid.UUID) (db.UserRecord, error)
	GroupByID(context.Context, uuid.UUID) (db.GroupRecord, error)
	GlobalServiceAccountByID(context.Context, uuid.UUID) (db.ServiceAccountRecord, error)
	ListGrantableIdentities(context.Context, string, string, int, int) ([]db.GrantableIdentityRecord, int64, error)
}
type ZoneCatalog interface {
	ZoneTargetsExist(context.Context, uuid.UUID, []authz.ZoneTarget) (bool, error)
}

type Service struct {
	authorizer    Authorizer
	relationships Relationships
	store         Store
	locker        locking.Locker
	catalog       ZoneCatalog
}

func NewService(authorizer Authorizer, relationships Relationships, store Store, locker locking.Locker, catalog ZoneCatalog) (*Service, error) {
	if authorizer == nil || relationships == nil || store == nil || locker == nil || catalog == nil {
		return nil, ErrInvalid
	}
	return &Service{authorizer: authorizer, relationships: relationships, store: store, locker: locker, catalog: catalog}, nil
}

func (s *Service) authorizeEnvironment(ctx context.Context, actor authz.Principal, permission authz.Permission, environmentID uuid.UUID) error {
	if err := s.authorizer.Authorize(ctx, actor, permission, authz.Environment(environmentID.String())); err != nil {
		return err
	}
	if _, err := s.store.EnvironmentByID(ctx, environmentID); err != nil {
		if errors.Is(err, db.ErrEnvironmentNotFound) {
			return environment.ErrEnvironmentNotFound
		}
		return err
	}
	return nil
}

func (s *Service) authorizeActor(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, role authz.Relation) error {
	permission := authz.PermissionManageEnvironment
	if role == authz.RelationOwner {
		permission = authz.PermissionDeleteEnvironment
	}
	return s.authorizeEnvironment(ctx, actor, permission, environmentID)
}

func (s *Service) principal(ctx context.Context, p authz.Principal) (directoryIdentity, error) {
	id, err := uuid.Parse(p.ID)
	if err != nil || id == uuid.Nil {
		return directoryIdentity{}, ErrInvalid
	}
	switch p.Kind {
	case authz.PrincipalUser:
		u, err := s.store.UserByID(ctx, id)
		if err != nil {
			if errors.Is(err, db.ErrUserNotFound) {
				return directoryIdentity{}, ErrNotFound
			}
			return directoryIdentity{}, err
		}
		return directoryIdentity{Name: u.DisplayName, Email: u.Email, active: u.Status == "active"}, nil
	case authz.PrincipalGroup:
		g, err := s.store.GroupByID(ctx, id)
		if err != nil {
			if errors.Is(err, db.ErrGroupNotFound) {
				return directoryIdentity{}, ErrNotFound
			}
			return directoryIdentity{}, err
		}
		return directoryIdentity{Name: g.Name, active: true}, nil
	case authz.PrincipalServiceAccount:
		a, err := s.store.GlobalServiceAccountByID(ctx, id)
		if err != nil {
			if errors.Is(err, db.ErrServiceAccountNotFound) {
				return directoryIdentity{}, ErrNotFound
			}
			return directoryIdentity{}, err
		}
		return directoryIdentity{Name: a.Name, active: a.Status == "active"}, nil
	default:
		return directoryIdentity{}, ErrInvalid
	}
}

// requireEnabled keeps disabled identities visible in access listings
// and removable from environments, while preventing new or changed grants
// from being assigned to an identity that cannot authenticate.
func (i directoryIdentity) requireEnabled() error {
	if !i.active {
		return ErrDisabled
	}
	return nil
}

func (s *Service) List(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) ([]Grant, error) {
	if environmentID == uuid.Nil {
		return nil, ErrInvalid
	}
	if err := s.authorizeEnvironment(ctx, actor, authz.PermissionViewEnvironment, environmentID); err != nil {
		return nil, err
	}
	grants, err := s.relationships.ReadEnvironmentGrants(ctx, environmentID.String())
	if err != nil {
		return nil, err
	}
	result := make([]Grant, 0, len(grants))
	for principal, roles := range grants {
		display, err := s.principal(ctx, principal)
		if err != nil {
			return nil, err
		}
		for role, targets := range roles {
			scope := ScopeAllZones
			if len(targets) != 0 {
				scope = ScopeSelectedZones
			}
			result = append(result, Grant{
				Principal: principal, PrincipalName: display.Name, PrincipalEmail: display.Email,
				Role: role, Scope: scope, ZoneTargets: targets,
			})
		}
	}
	slices.SortFunc(result, func(left, right Grant) int {
		byPrincipalAndScope := cmp.Or(
			cmp.Compare(left.PrincipalName, right.PrincipalName),
			cmp.Compare(left.Principal.ID, right.Principal.ID),
			cmp.Compare(left.Principal.Kind, right.Principal.Kind),
			cmp.Compare(left.Scope, right.Scope),
		)
		if byPrincipalAndScope != 0 {
			return byPrincipalAndScope
		}
		if left.Scope == ScopeSelectedZones {
			if byTarget := authz.CompareZoneTargets(left.ZoneTargets[0], right.ZoneTargets[0]); byTarget != 0 {
				return byTarget
			}
		}
		return cmp.Compare(left.Role, right.Role)
	})
	return result, nil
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
	if err := s.authorizeEnvironment(ctx, actor, authz.PermissionManageEnvironment, environmentID); err != nil {
		return IdentityPage{}, err
	}
	if limit == 0 {
		limit = 50
	}
	rows, total, err := s.store.ListGrantableIdentities(ctx, strings.TrimSpace(search), string(kind), limit, offset)
	if err != nil {
		return IdentityPage{}, errors.Join(ErrDirectory, err)
	}
	items := make([]Identity, 0, len(rows))
	for _, row := range rows {
		items = append(items, Identity{Principal: authz.Principal{Kind: authz.PrincipalKind(row.Kind), ID: row.ID.String()}, Name: row.Name, Email: row.Email})
	}
	return IdentityPage{Items: items, Total: total, Limit: limit, Offset: offset}, nil
}

func (s *Service) CreateScoped(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, principal authz.Principal, role authz.Relation, scope Scope, targets []authz.ZoneTarget) (Grant, error) {
	if environmentID == uuid.Nil || authz.EnvironmentRoleRank(role) == 0 {
		return Grant{}, ErrInvalid
	}
	targets, err := normalizeScope(scope, role, targets)
	if err != nil {
		return Grant{}, err
	}
	var result Grant
	err = s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizeActor(lockContext, actor, environmentID, role); err != nil {
			return err
		}
		identity, err := s.principal(lockContext, principal)
		if err != nil {
			return err
		}
		if err := identity.requireEnabled(); err != nil {
			return err
		}
		if scope == ScopeSelectedZones {
			if err := s.validateZoneTargets(lockContext, environmentID, targets); err != nil {
				return err
			}
		}
		grants, err := s.relationships.ReadPrincipalEnvironmentGrants(lockContext, principal, environmentID.String())
		if err != nil {
			return err
		}
		if _, exists := grants[role]; exists {
			return ErrConflict
		}
		if err := s.relationships.EnsureEnvironmentGrant(lockContext, principal, role, environmentID.String(), targets); err != nil {
			return err
		}
		result = Grant{Principal: principal, PrincipalName: identity.Name, PrincipalEmail: identity.Email, Role: role, Scope: scope, ZoneTargets: append([]authz.ZoneTarget(nil), targets...)}
		return nil
	})
	return result, err
}

// UpdateRoleScoped updates one specific existing role grant. The old role is
// part of the route because a principal may hold several independent grants
// in one environment (for example, unrestricted viewer plus operator on a
// selected set of zones).
func (s *Service) UpdateRoleScoped(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, principal authz.Principal, oldRole, role authz.Relation, scope Scope, targets []authz.ZoneTarget) (Grant, error) {
	if environmentID == uuid.Nil || authz.EnvironmentRoleRank(oldRole) == 0 || authz.EnvironmentRoleRank(role) == 0 {
		return Grant{}, ErrInvalid
	}
	targets, err := normalizeScope(scope, role, targets)
	if err != nil {
		return Grant{}, err
	}
	authorizationRole := role
	if oldRole == authz.RelationOwner {
		authorizationRole = authz.RelationOwner
	}
	var result Grant
	err = s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizeActor(lockContext, actor, environmentID, authorizationRole); err != nil {
			return err
		}
		identity, err := s.principal(lockContext, principal)
		if err != nil {
			return err
		}
		if err := identity.requireEnabled(); err != nil {
			return err
		}
		if scope == ScopeSelectedZones {
			if err := s.validateZoneTargets(lockContext, environmentID, targets); err != nil {
				return err
			}
		}
		grants, err := s.relationships.ReadPrincipalEnvironmentGrants(lockContext, principal, environmentID.String())
		if err != nil {
			return err
		}
		previous, exists := grants[oldRole]
		if !exists {
			return ErrNotFound
		}
		if _, exists := grants[role]; role != oldRole && exists {
			return ErrConflict
		}
		if oldRole == authz.RelationOwner && role != authz.RelationOwner {
			if err := s.relationships.EnsureEnvironmentOwnerRetained(lockContext, principal, environmentID.String()); err != nil {
				return err
			}
		}

		if err := s.relationships.ReplaceGrant(lockContext, principal, oldRole, role, environmentID.String(), previous, targets); err != nil {
			return err
		}
		result = Grant{Principal: principal, PrincipalName: identity.Name, PrincipalEmail: identity.Email, Role: role, Scope: scope, ZoneTargets: append([]authz.ZoneTarget(nil), targets...)}
		return nil
	})
	return result, err
}

func normalizeScope(scope Scope, role authz.Relation, targets []authz.ZoneTarget) ([]authz.ZoneTarget, error) {
	switch scope {
	case ScopeAllZones:
		if len(targets) != 0 {
			return nil, ErrInvalid
		}
		return nil, nil
	case ScopeSelectedZones:
		if role == authz.RelationOwner || len(targets) == 0 || len(targets) > 100 {
			return nil, ErrInvalid
		}
		seen := make(map[authz.ZoneTarget]struct{}, len(targets))
		result := make([]authz.ZoneTarget, 0, len(targets))
		for _, target := range targets {
			serverID, err := uuid.Parse(target.ServerID)
			if err != nil || serverID == uuid.Nil || !target.Valid() {
				return nil, ErrInvalid
			}
			target.ServerID = serverID.String()
			if _, exists := seen[target]; exists {
				return nil, ErrInvalid
			}
			seen[target] = struct{}{}
			result = append(result, target)
		}
		slices.SortFunc(result, authz.CompareZoneTargets)
		return result, nil
	default:
		return nil, ErrInvalid
	}
}

func (s *Service) validateZoneTargets(ctx context.Context, environmentID uuid.UUID, targets []authz.ZoneTarget) error {
	exists, err := s.catalog.ZoneTargetsExist(ctx, environmentID, targets)
	if err != nil {
		return err
	}
	if !exists {
		return ErrInvalid
	}
	return nil
}

// DeleteRole removes every tuple belonging to one principal/role pair in an
// environment. This is the stable API identity for a grant: a principal may
// hold several roles, and selected-zone grants are represented by one tuple
// per zone.
func (s *Service) DeleteRole(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, principal authz.Principal, role authz.Relation) (Grant, error) {
	if environmentID == uuid.Nil || authz.EnvironmentRoleRank(role) == 0 {
		return Grant{}, ErrInvalid
	}
	var result Grant
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizeActor(lockContext, actor, environmentID, role); err != nil {
			return err
		}
		identity, err := s.principal(lockContext, principal)
		if err != nil {
			return err
		}
		grants, err := s.relationships.ReadPrincipalEnvironmentGrants(lockContext, principal, environmentID.String())
		if err != nil {
			return err
		}
		targets, exists := grants[role]
		if !exists {
			return ErrNotFound
		}
		if role == authz.RelationOwner {
			if err := s.relationships.EnsureEnvironmentOwnerRetained(lockContext, principal, environmentID.String()); err != nil {
				return err
			}
		}
		if err := s.relationships.DeleteEnvironmentGrant(lockContext, principal, role, environmentID.String(), targets); err != nil {
			return err
		}
		result = Grant{Principal: principal, PrincipalName: identity.Name, PrincipalEmail: identity.Email, Role: role}
		return nil
	})
	return result, err
}

var _ Relationships = (*authz.RelationshipAdapter)(nil)
