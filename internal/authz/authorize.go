package authz

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

type Permission string

const (
	PermissionViewEnvironment   Permission = "environment.view"
	PermissionManageEnvironment Permission = "environment.manage"
	PermissionDeleteEnvironment Permission = "environment.delete"
	PermissionOperateServer     Permission = "server.operate"
	PermissionManageServer      Permission = "server.manage"
	PermissionViewZone          Permission = "zone.view"
	PermissionOperateZone       Permission = "zone.operate"
	PermissionManageZone        Permission = "zone.manage"
	PermissionManageSystem      Permission = "system.manage"
)

var (
	ErrInvalidPermission        = errors.New("invalid authorization permission")
	ErrForbidden                = errors.New("forbidden")
	ErrNotFound                 = errors.New("resource not found")
	ErrAuthorizationUnavailable = errors.New("authorization unavailable")
)

type RelationshipChecker interface {
	Check(context.Context, Principal, Relation, Resource) (bool, error)
	CheckZone(context.Context, Principal, Relation, string, ZoneTarget) (bool, error)
	EffectiveZoneRole(context.Context, Principal, string, ZoneTarget) (Relation, error)
}

// AuthorizationObserver receives bounded authorization outcomes without
// coupling this package to a metrics or tracing implementation.
type AuthorizationObserver interface {
	ObserveAuthz(operation, decision string, duration time.Duration)
}

// RequestAuthorizer admits active request principals before mapping application
// permissions to the fixed relationship model. Raw relationship checks remain
// available for directory projections and identity lifecycle policies.
type RequestAuthorizer struct {
	checker        RelationshipChecker
	activity       PrincipalActivity
	loadCredential func(context.Context, uuid.UUID) (db.APITokenRecord, error)
	observer       AuthorizationObserver
}

func NewRequestAuthorizer(checker RelationshipChecker, activity PrincipalActivity, loadCredential func(context.Context, uuid.UUID) (db.APITokenRecord, error), observer AuthorizationObserver) (*RequestAuthorizer, error) {
	if checker == nil || activity == nil || loadCredential == nil {
		return nil, ErrAuthorizationUnavailable
	}
	return &RequestAuthorizer{checker: checker, activity: activity, loadCredential: loadCredential, observer: observer}, nil
}

// Admit checks live actor state and supplies the credential ceiling for one
// authorization or discovery operation. HTTP reads reuse the bearer admission.
func (a *RequestAuthorizer) Admit(ctx context.Context, principal Principal) (context.Context, error) {
	if _, err := principal.tupleValue(); err != nil {
		return nil, err
	}
	if principal.Kind != PrincipalUser && principal.Kind != PrincipalServiceAccount {
		return nil, ErrInvalidPrincipal
	}
	if err := ctx.Err(); err != nil {
		return nil, authorizationUnavailable(err)
	}
	if principal.CredentialID != "" {
		if scope, ok := ctx.Value(credentialScopeKey{}).(admittedCredential); ok && scope.read && scope.principal == principal {
			return ctx, nil
		}
		admitted, err := a.admitCredential(ctx, principal)
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrInvalidPrincipal) {
			return nil, err
		}
		if err != nil {
			return nil, authorizationUnavailable(err)
		}
		return admitted, nil
	}
	enabled, err := a.activity.PrincipalEnabled(ctx, principal)
	if err != nil {
		return nil, authorizationUnavailable(err)
	}
	if !enabled {
		return nil, ErrForbidden
	}
	return ctx, nil
}

// Authorize checks a resource and returns a typed denial for a valid principal
// that lacks the requested permission. Dependency failures remain errors and
// are never interpreted as an allow.
func (a *RequestAuthorizer) Authorize(ctx context.Context, principal Principal, permission Permission, resource Resource) (err error) {
	started := time.Now()
	defer func() {
		a.observe(permission, started, err)
	}()
	relation, err := permissionRelation(permission, resource)
	if err != nil {
		return err
	}
	if _, err := resource.tupleValue(); err != nil {
		return err
	}
	ctx, err = a.Admit(ctx, principal)
	if err != nil {
		return err
	}
	allowed, err := a.checker.Check(ctx, principal, relation, resource)
	if err != nil {
		if errors.Is(err, ErrInvalidPrincipal) || errors.Is(err, ErrInvalidResource) || errors.Is(err, ErrInvalidRelation) {
			return err
		}
		return authorizationUnavailable(err)
	}
	if !allowed {
		return ErrForbidden
	}
	return nil
}

func (a *RequestAuthorizer) observe(permission Permission, started time.Time, err error) {
	if a.observer == nil {
		return
	}
	decision := "error"
	switch {
	case errors.Is(err, ErrForbidden):
		decision = "deny"
	case err == nil:
		decision = "allow"
	}
	a.observer.ObserveAuthz(string(permission), decision, time.Since(started))
}

func authorizationUnavailable(err error) error {
	causes := []error{ErrAuthorizationUnavailable}
	for _, sentinel := range []error{ErrAuthorizationStore, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, sentinel) {
			causes = append(causes, sentinel)
		}
	}
	return errors.Join(causes...)
}

// AuthorizeHidden applies the API policy used for environment and server lookups:
// callers cannot distinguish a resource they cannot access from one that does
// not exist. Store outages are kept distinct so the transport can return a
// service-unavailable response rather than masking an operational failure.
func (a *RequestAuthorizer) AuthorizeHidden(ctx context.Context, principal Principal, permission Permission, resource Resource) error {
	err := a.Authorize(ctx, principal, permission, resource)
	if errors.Is(err, ErrForbidden) {
		return ErrNotFound
	}
	return err
}

func (a *RequestAuthorizer) RequireGlobalAdministrator(ctx context.Context, principal Principal) error {
	return a.Authorize(ctx, principal, PermissionManageSystem, System("global"))
}

func (a *RequestAuthorizer) AuthorizeZone(ctx context.Context, principal Principal, permission Permission, environmentID string, target ZoneTarget) (err error) {
	started := time.Now()
	defer func() {
		a.observe(permission, started, err)
	}()
	if !validIdentifier(environmentID) || !target.Valid() {
		return ErrInvalidResource
	}
	if permission != PermissionViewZone && permission != PermissionOperateZone && permission != PermissionManageZone {
		return ErrInvalidPermission
	}
	ctx, err = a.Admit(ctx, principal)
	if err != nil {
		return err
	}
	relation := RelationViewer
	switch permission {
	case PermissionOperateZone:
		relation = RelationOperator
	case PermissionManageZone:
		relation = RelationAdmin
	}
	allowed, err := a.checker.CheckZone(ctx, principal, relation, environmentID, target)
	if err != nil {
		return authorizationUnavailable(err)
	}
	if !allowed {
		return ErrForbidden
	}
	return nil
}

// AuthorizeZoneRead returns the role that authorizes the detail response.
func (a *RequestAuthorizer) AuthorizeZoneRead(ctx context.Context, principal Principal, environmentID string, target ZoneTarget) (_ Relation, err error) {
	started := time.Now()
	defer func() {
		a.observe(PermissionViewZone, started, err)
	}()
	if !validIdentifier(environmentID) || !target.Valid() {
		return "", ErrInvalidResource
	}
	ctx, err = a.Admit(ctx, principal)
	if err != nil {
		return "", err
	}
	role, err := a.checker.EffectiveZoneRole(ctx, principal, environmentID, target)
	if err != nil {
		return "", authorizationUnavailable(err)
	}
	if role == "" {
		return "", ErrForbidden
	}
	return role, nil
}

func permissionRelation(permission Permission, resource Resource) (Relation, error) {
	switch permission {
	case PermissionViewEnvironment:
		if resource.Kind != ResourceEnvironment {
			return "", ErrInvalidResource
		}
		return RelationViewer, nil
	case PermissionManageEnvironment:
		if resource.Kind != ResourceEnvironment {
			return "", ErrInvalidResource
		}
		return RelationAdmin, nil
	case PermissionDeleteEnvironment:
		if resource.Kind != ResourceEnvironment {
			return "", ErrInvalidResource
		}
		return RelationOwner, nil
	case PermissionOperateServer:
		if resource.Kind != ResourceServer {
			return "", ErrInvalidResource
		}
		return RelationOperator, nil
	case PermissionManageServer:
		if resource.Kind != ResourceServer {
			return "", ErrInvalidResource
		}
		return RelationAdmin, nil
	case PermissionManageSystem:
		if resource.Kind != ResourceSystem {
			return "", ErrInvalidResource
		}
		return RelationAdmin, nil
	default:
		return "", ErrInvalidPermission
	}
}
