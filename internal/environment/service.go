package environment

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

var (
	ErrEnvironmentNotFound     = errors.New("environment not found")
	ErrEnvironmentInput        = errors.New("invalid environment input")
	ErrEnvironmentInconsistent = errors.New("environment authorization is inconsistent")
	ErrEnvironmentDependencies = errors.New("environment has dependent resources")
)

const MaxEnvironmentSearchLength = 128

type Environment struct {
	ID   uuid.UUID
	Name string
	// Role is the effective environment-wide role for reads. Ancestor-only
	// visibility through a narrower grant leaves it empty.
	Role      authz.Relation
	CreatedAt time.Time
	UpdatedAt time.Time
}

type EnvironmentPage struct {
	Items  []Environment
	Total  int64
	Limit  int
	Offset int
}

type EnvironmentService struct {
	store         Store
	authorizer    *authz.RequestAuthorizer
	relationships environmentRelationships
	locker        locking.Locker
}

type environmentRelationships interface {
	Ensure(context.Context, authz.Principal, authz.Relation, authz.Resource) error
	VisibleEnvironmentIDs(context.Context, authz.Principal) ([]string, error)
	EnvironmentRoles(context.Context, authz.Principal, []string) (map[string]authz.Relation, error)
	ListPrincipalScopedGrants(context.Context, authz.Principal, string) ([]authz.ScopedRole, error)
	DeleteEnvironmentGrants(context.Context, string) (bool, error)
}

func NewEnvironmentService(store Store, authorizer *authz.RequestAuthorizer, relationships environmentRelationships, locker locking.Locker) (*EnvironmentService, error) {
	if store == nil || authorizer == nil || relationships == nil || locker == nil {
		return nil, ErrInvalidEnvironment
	}
	return &EnvironmentService{store: store, authorizer: authorizer, relationships: relationships, locker: locker}, nil
}

func (s *EnvironmentService) Create(ctx context.Context, actor authz.Principal, name string) (Environment, error) {
	normalizedName, err := normalizeEnvironmentName(name)
	if err != nil {
		return Environment{}, err
	}
	var result Environment
	err = s.locker.Lock(ctx, func(ctx context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
			return err
		}
		now := time.Now().UTC()
		requested := db.EnvironmentRecord{ID: uuid.New(), Name: normalizedName, CreatedAt: now, UpdatedAt: now}
		// Publish only after the owner grant exists.
		if err := s.relationships.Ensure(ctx, actor, authz.RelationOwner, authz.Environment(requested.ID.String())); err != nil {
			return err
		}
		record, err := s.store.CreateEnvironment(ctx, requested)
		if err != nil {
			return err
		}
		result = environmentFromRecord(record)
		return nil
	})
	return result, err
}

func (s *EnvironmentService) List(ctx context.Context, actor authz.Principal, search string, limit, offset int) (EnvironmentPage, error) {
	search = strings.TrimSpace(search)
	if !utf8.ValidString(search) || strings.ContainsRune(search, '\x00') || utf8.RuneCountInString(search) > MaxEnvironmentSearchLength || limit < 0 || limit > 100 || offset < 0 || offset > math.MaxInt32 {
		return EnvironmentPage{}, ErrEnvironmentInput
	}
	if limit == 0 {
		limit = 100
	}
	ctx, err := s.authorizer.Admit(ctx, actor)
	if err != nil {
		return EnvironmentPage{}, err
	}
	visible, err := s.relationships.VisibleEnvironmentIDs(ctx, actor)
	if err != nil {
		return EnvironmentPage{}, err
	}
	var allowedIDs []uuid.UUID
	if visible != nil {
		allowedIDs = make([]uuid.UUID, 0, len(visible))
		for _, value := range visible {
			id, err := uuid.Parse(value)
			if err != nil || id == uuid.Nil {
				return EnvironmentPage{}, ErrEnvironmentInconsistent
			}
			allowedIDs = append(allowedIDs, id)
		}
	}
	records, total, err := s.store.ListEnvironments(ctx, search, allowedIDs, limit, offset)
	if err != nil {
		return EnvironmentPage{}, err
	}
	ids := make([]string, 0, len(records))
	for _, record := range records {
		ids = append(ids, record.ID.String())
	}
	roles, err := s.relationships.EnvironmentRoles(ctx, actor, ids)
	if err != nil {
		return EnvironmentPage{}, err
	}
	page := EnvironmentPage{Items: make([]Environment, 0, len(records)), Total: total, Limit: limit, Offset: offset}
	for _, record := range records {
		role, exists := roles[record.ID.String()]
		if exists && authz.EnvironmentRoleRank(role) == 0 {
			return EnvironmentPage{}, ErrEnvironmentInconsistent
		}
		page.Items = append(page.Items, environmentWithRole(record, role))
	}
	return page, nil
}

func (s *EnvironmentService) Get(ctx context.Context, actor authz.Principal, id uuid.UUID) (Environment, error) {
	if id == uuid.Nil {
		return Environment{}, ErrEnvironmentInput
	}
	ctx, err := s.authorizer.Admit(ctx, actor)
	if err != nil {
		return Environment{}, err
	}
	roles, err := s.relationships.EnvironmentRoles(ctx, actor, []string{id.String()})
	if err != nil {
		return Environment{}, err
	}
	role, broad := roles[id.String()]
	if broad {
		if authz.EnvironmentRoleRank(role) == 0 {
			return Environment{}, ErrEnvironmentInconsistent
		}
	} else {
		grants, err := s.relationships.ListPrincipalScopedGrants(ctx, actor, id.String())
		if err != nil {
			return Environment{}, err
		}
		visible := false
		for _, grant := range grants {
			if grant.EnvironmentID == id.String() {
				visible = true
				break
			}
		}
		if !visible {
			return Environment{}, authz.ErrNotFound
		}
	}
	record, err := s.store.EnvironmentByID(ctx, id)
	if errors.Is(err, db.ErrEnvironmentNotFound) {
		return Environment{}, ErrEnvironmentNotFound
	}
	if err != nil {
		return Environment{}, err
	}
	return environmentWithRole(record, role), nil
}

func (s *EnvironmentService) Update(ctx context.Context, actor authz.Principal, id uuid.UUID, name string) (Environment, error) {
	if id == uuid.Nil {
		return Environment{}, ErrEnvironmentInput
	}
	var result Environment
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		// Check authority under the same lock as the write.
		if err := s.authorizer.AuthorizeHidden(lockContext, actor, authz.PermissionManageEnvironment, authz.Environment(id.String())); err != nil {
			return err
		}
		normalizedName, err := normalizeEnvironmentName(name)
		if err != nil {
			return err
		}
		updated, err := s.store.UpdateEnvironment(lockContext, db.EnvironmentRecord{ID: id, Name: normalizedName, UpdatedAt: time.Now().UTC()})
		if errors.Is(err, db.ErrEnvironmentNotFound) {
			return ErrEnvironmentNotFound
		}
		if err != nil {
			return err
		}
		result = environmentFromRecord(updated)
		return nil
	})
	return result, err
}

func (s *EnvironmentService) Delete(ctx context.Context, actor authz.Principal, id uuid.UUID) error {
	if id == uuid.Nil {
		return ErrEnvironmentInput
	}
	return s.locker.Lock(ctx, func(ctx context.Context) error {
		if err := s.authorizer.AuthorizeHidden(ctx, actor, authz.PermissionDeleteEnvironment, authz.Environment(id.String())); err != nil {
			return err
		}
		hasServers, err := s.store.EnvironmentHasServers(ctx, id)
		if err != nil {
			return err
		}
		if hasServers {
			return ErrEnvironmentDependencies
		}
		deleteErr := s.store.DeleteEnvironment(ctx, id)
		if deleteErr != nil && !errors.Is(deleteErr, db.ErrEnvironmentNotFound) {
			return deleteErr
		}
		removed, err := s.relationships.DeleteEnvironmentGrants(ctx, id.String())
		if err == nil && !removed && deleteErr != nil {
			return ErrEnvironmentNotFound
		}
		return err
	})
}

func normalizeEnvironmentName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.ContainsRune(name, '\x00') || utf8.RuneCountInString(name) > 200 || !utf8.ValidString(name) {
		return "", ErrEnvironmentInput
	}
	return name, nil
}

func environmentFromRecord(record db.EnvironmentRecord) Environment {
	return Environment{ID: record.ID, Name: record.Name, CreatedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt}
}

func environmentWithRole(record db.EnvironmentRecord, role authz.Relation) Environment {
	value := environmentFromRecord(record)
	value.Role = role
	return value
}
