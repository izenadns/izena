package environment

import (
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

var (
	ErrEnvironmentNotFound     = db.ErrEnvironmentNotFound
	ErrEnvironmentInput        = errors.New("invalid environment input")
	ErrEnvironmentDependencies = db.ErrEnvironmentDependencies
	errVisibilityChanged       = errors.New("environment visibility changed during read")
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
	ChangeEnvironmentGrant(context.Context, authz.Principal, authz.Relation, authz.Relation, uuid.UUID, []authz.ResourceTarget, []authz.ResourceTarget) error
	ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error)
	ResourceRoles(context.Context, authz.Principal, []authz.Resource, ...authz.Relation) (map[authz.Resource]authz.Relation, error)
	ResourceRole(context.Context, authz.Principal, authz.Resource, ...authz.Relation) (authz.Relation, error)
	DeleteResourceGrants(context.Context, ...authz.Resource) (bool, error)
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
		// Grant the authenticated identity ownership before publishing. The
		// credential used for this request is not a permanent grant target.
		// An insert error can follow a commit. Never undo that row's owner.
		if err := s.relationships.ChangeEnvironmentGrant(ctx, actor.Identity(), "", authz.RelationOwner, requested.ID, nil, nil); err != nil {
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
	paths, err := s.relationships.ListEnvironmentPaths(ctx, actor, uuid.Nil, authz.RelationViewer)
	if err != nil {
		return EnvironmentPage{}, err
	}
	allowedIDs, scoped := environmentVisibility(paths)
	records, total, err := s.store.ListEnvironments(ctx, search, allowedIDs, scoped, limit, offset)
	if err != nil {
		return EnvironmentPage{}, err
	}
	// The count includes rows outside this page. Recheck the entire filter
	// after reading both, including when the page itself is empty.
	ctx, err = s.authorizer.Admit(authz.FreshRead(ctx), actor)
	if err != nil {
		return EnvironmentPage{}, err
	}
	current, err := s.relationships.ListEnvironmentPaths(ctx, actor, uuid.Nil, authz.RelationViewer)
	if err != nil {
		return EnvironmentPage{}, err
	}
	if (paths == nil) != (current == nil) || !maps.Equal(paths, current) {
		return EnvironmentPage{}, errVisibilityChanged
	}
	resources := make([]authz.Resource, len(records))
	for index, record := range records {
		resources[index] = authz.Environment(record.ID)
	}
	roles, err := s.relationships.ResourceRoles(ctx, actor, resources)
	if err != nil {
		return EnvironmentPage{}, err
	}
	page := EnvironmentPage{Items: make([]Environment, 0, len(records)), Total: total, Limit: limit, Offset: offset}
	for index, record := range records {
		resource := resources[index]
		role := roles[resource]
		if role == "" && (current == nil || current[resource] != "") {
			return EnvironmentPage{}, errVisibilityChanged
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
	role, paths, err := s.environmentAccess(ctx, actor, id)
	if err != nil {
		return Environment{}, err
	}
	allowedIDs, registrations := environmentVisibility(paths)
	missing := authz.ErrNotFound
	if role != "" {
		allowedIDs, missing = []uuid.UUID{id}, ErrEnvironmentNotFound
	}
	records, _, err := s.store.ListEnvironments(ctx, "", allowedIDs, registrations, 0, 0)
	if err != nil {
		return Environment{}, err
	}
	if len(records) == 0 || records[0].ID != id {
		return Environment{}, missing
	}
	ctx, err = s.authorizer.Admit(authz.FreshRead(ctx), actor)
	if err != nil {
		return Environment{}, err
	}
	role, current, err := s.environmentAccess(ctx, actor, id)
	if err != nil {
		return Environment{}, err
	}
	if role == "" && !maps.Equal(paths, current) {
		return Environment{}, authz.ErrNotFound
	}
	return environmentWithRole(records[0], role), nil
}

func (s *EnvironmentService) environmentAccess(ctx context.Context, actor authz.Principal, id uuid.UUID) (authz.Relation, map[authz.Resource]authz.Relation, error) {
	role, err := s.relationships.ResourceRole(ctx, actor, authz.Environment(id))
	if err != nil || role != "" {
		return role, nil, err
	}
	paths, err := s.relationships.ListEnvironmentPaths(ctx, actor, id, authz.RelationViewer)
	if err == nil && len(paths) == 0 {
		return "", nil, authz.ErrNotFound
	}
	return "", paths, err
}

func environmentVisibility(paths map[authz.Resource]authz.Relation) ([]uuid.UUID, []db.ResourceRegistration) {
	if paths == nil {
		return nil, nil
	}
	allowed := []uuid.UUID{}
	unique := make(map[db.ResourceRegistration]struct{})
	for path := range paths {
		if path.Kind == authz.ResourceEnvironment {
			allowed = append(allowed, path.EnvironmentID)
			continue
		}
		unique[db.ResourceRegistration{Parent: path.Parent, EnvironmentID: path.EnvironmentID}] = struct{}{}
	}
	return allowed, slices.Collect(maps.Keys(unique))
}

func (s *EnvironmentService) Update(ctx context.Context, actor authz.Principal, id uuid.UUID, name string) (Environment, error) {
	if id == uuid.Nil {
		return Environment{}, ErrEnvironmentInput
	}
	var result Environment
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		// Check authority under the same lock as the write.
		if err := s.authorizer.AuthorizeHidden(lockContext, actor, authz.RelationAdmin, authz.Environment(id)); err != nil {
			return err
		}
		normalizedName, err := normalizeEnvironmentName(name)
		if err != nil {
			return err
		}
		updated, err := s.store.UpdateEnvironment(lockContext, db.EnvironmentRecord{ID: id, Name: normalizedName, UpdatedAt: time.Now().UTC()})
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
		if err := s.authorizer.AuthorizeHidden(ctx, actor, authz.RelationOwner, authz.Environment(id)); err != nil {
			return err
		}
		deleteErr := s.store.DeleteEnvironment(ctx, id)
		if deleteErr != nil && !errors.Is(deleteErr, db.ErrEnvironmentNotFound) {
			return deleteErr
		}
		removed, err := s.relationships.DeleteResourceGrants(ctx, authz.Environment(id))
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
