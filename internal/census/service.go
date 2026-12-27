package census

import (
	"context"
	"errors"
	"maps"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

// ErrUnavailable reports that census dependencies could not satisfy a read.
var ErrUnavailable = errors.New("census service unavailable")

type EnvironmentReader func(context.Context, uuid.UUID, db.EnvironmentTargets, int) (Snapshot, error)

type EnvironmentLookup interface {
	ResourceParents(context.Context, []db.ParentRef) (map[db.ParentRef]uuid.UUID, error)
}

// Authorizer verifies access before reading and before returning a projection.
type Authorizer interface {
	AuthorizeEnvironmentView(context.Context, authz.Principal, uuid.UUID, authz.EnvironmentPathLister) (authz.EnvironmentReadScope, error)
	CheckBrowser(context.Context, uuid.UUID) error
}

type Service struct {
	store      EnvironmentLookup
	authorizer Authorizer
	paths      authz.EnvironmentPathLister
	read       EnvironmentReader
	project    func(Snapshot, uuid.UUID, db.EnvironmentTargets) InventorySummary
}

func NewService(store EnvironmentLookup, authorizer Authorizer, paths authz.EnvironmentPathLister, read EnvironmentReader) (*Service, error) {
	if store == nil || authorizer == nil || paths == nil || read == nil {
		return nil, ErrUnavailable
	}
	return &Service{store: store, authorizer: authorizer, paths: paths, read: read}, nil
}

type EnvironmentSummary struct {
	AuditSummary
	InventorySummary
}

type AuditSummary struct {
	AuditActivity   []AuditDaySummary
	AuditByResource []BucketCount
}

// Environment uses the same resolved scope for the activity timeline and the inventory.
func (s *Service) Environment(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) (EnvironmentSummary, error) {
	return authorizedView(ctx, s, actor, environmentID, AuditWindowDays, func(view Snapshot, scope db.EnvironmentTargets) (EnvironmentSummary, error) {
		var summary EnvironmentSummary
		summary.AuditActivity, summary.AuditByResource = summarizeAudit(view)
		if s.project != nil {
			summary.InventorySummary = s.project(view, environmentID, scope)
		}
		return summary, nil
	})
}

func (s *Service) environmentScope(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) (db.EnvironmentTargets, authz.EnvironmentReadScope, error) {
	readScope, err := s.authorizer.AuthorizeEnvironmentView(ctx, actor, environmentID, s.paths)
	if errors.Is(err, authz.ErrInvalidResource) {
		return nil, readScope, authz.ErrNotFound
	} else if err != nil {
		return nil, readScope, err
	}
	if environmentID == uuid.Nil {
		return nil, readScope, authz.ErrNotFound
	}
	scope, err := readScope.Resolve(ctx, environmentID, s.store.ResourceParents)
	if errors.Is(err, authz.ErrForbidden) {
		return nil, readScope, err
	}
	if err != nil {
		return nil, readScope, errors.Join(ErrUnavailable, err)
	}
	return scope, readScope, nil
}

func (s *Service) confirmScope(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, readScope authz.EnvironmentReadScope) error {
	if actor.CredentialID == uuid.Nil {
		if err := s.authorizer.CheckBrowser(ctx, actor.ID); err != nil {
			return err
		}
	}
	current, err := s.authorizer.AuthorizeEnvironmentView(authz.FreshRead(ctx), actor, environmentID, s.paths)
	if err != nil {
		return err
	}
	if !current.Unrestricted && (readScope.Unrestricted || !maps.Equal(readScope.Paths, current.Paths)) {
		return authz.ErrForbidden
	}
	return nil
}

// Return only a projection verified against the caller's current scope.
func authorizedView[T any](ctx context.Context, s *Service, actor authz.Principal, environmentID uuid.UUID, days int, project func(Snapshot, db.EnvironmentTargets) (T, error)) (T, error) {
	var zero T
	scope, initial, err := s.environmentScope(ctx, actor, environmentID)
	if err != nil {
		return zero, err
	}
	snapshot, err := s.read(ctx, environmentID, scope, days)
	if err != nil {
		return zero, errors.Join(ErrUnavailable, err)
	}
	if len(snapshot.Environments) == 0 {
		return zero, authz.ErrNotFound
	}
	result, err := project(snapshot, scope)
	if err != nil {
		return zero, err
	}
	if err := s.confirmScope(ctx, actor, environmentID, initial); err != nil {
		return zero, err
	}
	return result, nil
}
