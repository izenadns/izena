package authz

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

var (
	ErrForbidden = errors.New("forbidden")
	ErrNotFound  = errors.New("resource not found")
)

type RelationshipChecker func(context.Context, Principal, Resource, ...Relation) (Relation, error)
type EnvironmentPathLister func(context.Context, Principal, uuid.UUID, ...Relation) (map[Resource]Relation, error)
type BrowserAdmission func(context.Context, Principal) bool

// EnvironmentReadScope describes the resources a principal may view inside one environment.
// Unrestricted is true when the principal holds whole-environment viewer access.
type EnvironmentReadScope struct {
	Unrestricted bool
	Paths        map[Resource]Relation
}

// Resolve checks current registration ownership. A detached grant cannot
// expose either inventory or historical activity.
func (s EnvironmentReadScope) Resolve(ctx context.Context, env uuid.UUID, serverParents func(context.Context, []uuid.UUID) (map[uuid.UUID]uuid.UUID, error)) (db.EnvironmentTargets, error) {
	if s.Unrestricted {
		return nil, nil
	}
	targets := make(db.EnvironmentTargets)
	for path := range s.Paths {
		if path.EnvironmentID != env || path.ServerID == uuid.Nil {
			continue
		}
		switch path.Kind {
		case ResourceServer:
			targets[path.ServerID] = nil
		case ResourceZone:
			if targets.WholeServer(path.ServerID) {
				continue
			}
			if targets[path.ServerID] == nil {
				targets[path.ServerID] = map[string]bool{}
			}
			targets[path.ServerID][path.ZoneID] = true
		}
	}
	if len(targets) == 0 {
		return nil, ErrForbidden
	}
	parents, err := serverParents(ctx, targets.ServerIDs())
	if err != nil {
		return nil, err
	}
	for id := range targets {
		if parents[id] != env {
			delete(targets, id)
		}
	}
	if len(targets) == 0 {
		return nil, ErrForbidden
	}
	return targets, nil
}

// RequestAuthorizer admits active request principals before checking OpenFGA relations.
type RequestAuthorizer struct {
	checker        RelationshipChecker
	browser        BrowserAdmission
	loadCredential func(context.Context, uuid.UUID, bool) (db.APITokenRecord, error)
	observeAuthz   func(ctx context.Context, operation, decision string, duration time.Duration)
}

func NewRequestAuthorizer(checker RelationshipChecker, browser BrowserAdmission, loadCredential func(context.Context, uuid.UUID, bool) (db.APITokenRecord, error), observeAuthz func(context.Context, string, string, time.Duration)) (*RequestAuthorizer, error) {
	if checker == nil || browser == nil || loadCredential == nil {
		return nil, ErrAuthorizationStore
	}
	return &RequestAuthorizer{checker: checker, browser: browser, loadCredential: loadCredential, observeAuthz: observeAuthz}, nil
}

// Admit uses the verified browser identity or supplies the live bearer ceiling.
func (a *RequestAuthorizer) Admit(ctx context.Context, principal Principal) (context.Context, error) {
	if !principal.validRequestSubject() {
		return nil, ErrInvalidPrincipal
	}
	if err := ctx.Err(); err != nil {
		return nil, dependencyError(err)
	}
	if principal.CredentialID != uuid.Nil {
		if scope, _ := ctx.Value(credentialScopeKey{}).(admittedCredential); scope.principal == principal && scope.read {
			return ctx, nil
		}
		admitted, _, err := a.resolveCredential(ctx, principal.CredentialID, false, &principal)
		return admitted, err
	}
	if !a.browser(ctx, principal) {
		return nil, ErrForbidden
	}
	return ctx, nil
}

// Authorize checks a resource and returns a typed denial for a valid principal
// that lacks the requested permission. Dependency failures remain errors and
// are never interpreted as an allow.
func (a *RequestAuthorizer) Authorize(ctx context.Context, principal Principal, relation Relation, resource Resource) error {
	_, err := a.authorize(ctx, principal, relation, resource, relation)
	return err
}

func (a *RequestAuthorizer) authorize(ctx context.Context, principal Principal, relation Relation, resource Resource, choices ...Relation) (_ Relation, err error) {
	started := time.Now()
	operation, err := authorizationOperation(resource.Kind, relation)
	defer a.observe(ctx, operation, started, &err)
	if err != nil {
		return "", err
	}
	ctx, err = a.Admit(ctx, principal)
	if err != nil {
		return "", err
	}
	role, err := a.checker(ctx, principal, resource, choices...)
	if err != nil {
		return "", err
	}
	if role == "" {
		return "", ErrForbidden
	}
	return role, nil
}

func (a *RequestAuthorizer) observe(ctx context.Context, operation string, started time.Time, err *error) {
	if a.observeAuthz == nil {
		return
	}
	decision := "error"
	switch {
	case errors.Is(*err, ErrForbidden):
		decision = "deny"
	case *err == nil:
		decision = "allow"
	}
	a.observeAuthz(ctx, operation, decision, time.Since(started))
}

// AuthorizeHidden applies the API policy used for environment and server lookups:
// callers cannot distinguish a resource they cannot access from one that does
// not exist. Store outages are kept distinct so the transport can return a
// service-unavailable response rather than masking an operational failure.
func (a *RequestAuthorizer) AuthorizeHidden(ctx context.Context, principal Principal, relation Relation, resource Resource) error {
	err := a.Authorize(ctx, principal, relation, resource)
	if errors.Is(err, ErrForbidden) {
		return ErrNotFound
	}
	return err
}

func (a *RequestAuthorizer) RequireGlobalAdministrator(ctx context.Context, principal Principal) error {
	return a.Authorize(ctx, principal, RelationAdmin, System())
}

// AuthorizeZoneRead returns the role that authorizes the detail response.
func (a *RequestAuthorizer) AuthorizeZoneRead(ctx context.Context, principal Principal, environmentID uuid.UUID, target ZoneTarget) (Relation, error) {
	return a.authorize(ctx, principal, RelationViewer, Zone(environmentID, target))
}

// AuthorizeEnvironmentView admits the principal and resolves either whole-environment
// viewer access or scoped server/zone viewer paths within the environment.
func (a *RequestAuthorizer) AuthorizeEnvironmentView(ctx context.Context, principal Principal, environmentID uuid.UUID, listPaths EnvironmentPathLister) (_ EnvironmentReadScope, err error) {
	started := time.Now()
	defer a.observe(ctx, "environment.view", started, &err)
	if listPaths == nil {
		return EnvironmentReadScope{}, ErrAuthorizationStore
	}
	ctx, err = a.Admit(ctx, principal)
	if err != nil {
		return EnvironmentReadScope{}, err
	}
	if environmentID == uuid.Nil {
		return EnvironmentReadScope{}, ErrInvalidResource
	}
	role, err := a.checker(ctx, principal, Environment(environmentID), RelationViewer)
	if err != nil {
		return EnvironmentReadScope{}, err
	}
	if role != "" {
		return EnvironmentReadScope{Unrestricted: true}, nil
	}
	paths, err := listPaths(ctx, principal, environmentID, RelationViewer)
	if err != nil {
		return EnvironmentReadScope{}, err
	}
	if len(paths) == 0 {
		return EnvironmentReadScope{}, ErrForbidden
	}
	return EnvironmentReadScope{Paths: paths}, nil
}

func authorizationOperation(kind ResourceKind, relation Relation) (string, error) {
	switch kind {
	case ResourceEnvironment, ResourceServer, ResourceZone, ResourceSystem:
	default:
		return "", ErrInvalidResource
	}
	switch {
	case relation == RelationAdmin:
		return string(kind) + ".manage", nil
	case relation == RelationViewer && kind != ResourceSystem:
		return string(kind) + ".view", nil
	case relation == RelationOperator && (kind == ResourceServer || kind == ResourceZone):
		return string(kind) + ".operate", nil
	case relation == RelationOwner && kind == ResourceEnvironment:
		return "environment.delete", nil
	default:
		return "", ErrInvalidRelation
	}
}
