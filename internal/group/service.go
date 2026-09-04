// Package group owns global directory groups and their OpenFGA membership
// tuples. Groups are never scoped to an environment; environment roles are
// grants on the group userset and are managed by the access API.
package group

import (
	"context"
	"errors"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

const (
	DefaultPageSize = 50
	MaxPageSize     = 100
	MaxSearchLength = 128
)

var (
	ErrInvalid      = errors.New("invalid group")
	ErrNotFound     = errors.New("group not found")
	ErrConflict     = errors.New("group already exists")
	ErrInconsistent = errors.New("group membership is inconsistent")
)

type Group struct {
	ID          uuid.UUID
	Name        string
	Description string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	MemberIDs   []uuid.UUID
}

type Page struct {
	Items  []Group
	Total  int64
	Limit  int
	Offset int
}

type Repository interface {
	CreateGroup(context.Context, db.GroupRecord) (db.GroupRecord, error)
	GroupByID(context.Context, uuid.UUID) (db.GroupRecord, error)
	ListGroups(context.Context, string, int, int) (db.GroupPage, error)
	UpdateGroup(context.Context, db.GroupRecord) (db.GroupRecord, error)
	DeleteGroup(context.Context, uuid.UUID) error
	UsersByIDs(context.Context, []uuid.UUID) (map[uuid.UUID]db.UserRecord, error)
}

type Relationships interface {
	ListGroupMembers(context.Context, string) ([]authz.Principal, error)
	ReplaceGroupMembers(context.Context, string, map[authz.Principal]bool) error
	DeleteGroupRelationships(context.Context, string) error
}

type SystemAuthorizer interface {
	RequireGlobalAdministrator(context.Context, authz.Principal) error
}

type Service struct {
	repository    Repository
	relationships Relationships
	authorizer    SystemAuthorizer
	locker        locking.Locker
}

func NewService(repository Repository, relationships Relationships, authorizer SystemAuthorizer, locker locking.Locker) (*Service, error) {
	if repository == nil || relationships == nil || authorizer == nil || locker == nil {
		return nil, ErrInvalid
	}
	return &Service{repository: repository, relationships: relationships, authorizer: authorizer, locker: locker}, nil
}

func (s *Service) List(ctx context.Context, actor authz.Principal, search string, limit, offset int) (Page, error) {
	search = strings.TrimSpace(search)
	if !utf8.ValidString(search) || strings.ContainsRune(search, '\x00') || utf8.RuneCountInString(search) > MaxSearchLength || limit < 0 || limit > MaxPageSize || offset < 0 || offset > math.MaxInt32 {
		return Page{}, ErrInvalid
	}
	if limit == 0 {
		limit = DefaultPageSize
	}
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return Page{}, err
	}
	result, err := s.repository.ListGroups(ctx, search, limit, offset)
	if err != nil {
		return Page{}, err
	}
	page := Page{Total: result.Total, Limit: limit, Offset: offset, Items: make([]Group, 0, len(result.Items))}
	for _, record := range result.Items {
		ids, err := s.memberIDs(ctx, record.ID)
		if err != nil {
			return Page{}, err
		}
		page.Items = append(page.Items, fromRecord(record, ids))
	}
	return page, nil
}

func (s *Service) Create(ctx context.Context, actor authz.Principal, name, description string) (Group, error) {
	name, description, err := normalize(name, description)
	if err != nil {
		return Group{}, err
	}
	var result Group
	err = s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		now := time.Now().UTC()
		record, err := s.repository.CreateGroup(lockContext, db.GroupRecord{ID: uuid.New(), Name: name, Description: description, CreatedAt: now, UpdatedAt: now})
		if err != nil {
			if errors.Is(err, db.ErrGroupConflict) {
				return ErrConflict
			}
			return err
		}
		result = fromRecord(record, nil)
		return nil
	})
	return result, err
}

func (s *Service) Get(ctx context.Context, actor authz.Principal, id uuid.UUID) (Group, error) {
	if id == uuid.Nil {
		return Group{}, ErrInvalid
	}
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return Group{}, err
	}
	record, err := s.repository.GroupByID(ctx, id)
	if errors.Is(err, db.ErrGroupNotFound) {
		return Group{}, ErrNotFound
	}
	if err != nil {
		return Group{}, err
	}
	ids, err := s.memberIDs(ctx, id)
	if err != nil {
		return Group{}, err
	}
	return fromRecord(record, ids), nil
}

func (s *Service) ListMembers(ctx context.Context, actor authz.Principal, id uuid.UUID) ([]db.UserRecord, error) {
	value, err := s.Get(ctx, actor, id)
	if err != nil {
		return nil, err
	}
	users, err := s.repository.UsersByIDs(ctx, value.MemberIDs)
	if err != nil {
		return nil, err
	}
	members := make([]db.UserRecord, 0, len(value.MemberIDs))
	for _, memberID := range value.MemberIDs {
		member, exists := users[memberID]
		if !exists {
			return nil, db.ErrUserNotFound
		}
		members = append(members, member)
	}
	return members, nil
}

func (s *Service) Update(ctx context.Context, actor authz.Principal, id uuid.UUID, name, description *string) (Group, error) {
	if id == uuid.Nil || name == nil && description == nil {
		return Group{}, ErrInvalid
	}
	var result Group
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		current, err := s.repository.GroupByID(lockContext, id)
		if errors.Is(err, db.ErrGroupNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if name != nil {
			current.Name = *name
		}
		if description != nil {
			current.Description = *description
		}
		current.Name, current.Description, err = normalize(current.Name, current.Description)
		if err != nil {
			return err
		}
		// Resolve the OpenFGA-backed membership projection before changing the
		// directory record. A successful database update followed by a failed
		// membership read would otherwise return an error while the update had
		// already committed.
		ids, err := s.memberIDs(lockContext, id)
		if err != nil {
			return err
		}
		current.UpdatedAt = time.Now().UTC()
		updated, err := s.repository.UpdateGroup(lockContext, current)
		if errors.Is(err, db.ErrGroupConflict) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		result = fromRecord(updated, ids)
		return nil
	})
	return result, err
}

func (s *Service) SetMembers(ctx context.Context, actor authz.Principal, id uuid.UUID, userIDs []uuid.UUID) (Group, error) {
	if id == uuid.Nil || len(userIDs) > 1000 {
		return Group{}, ErrInvalid
	}
	var result Group
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		record, err := s.repository.GroupByID(lockContext, id)
		if errors.Is(err, db.ErrGroupNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		users, err := s.repository.UsersByIDs(lockContext, userIDs)
		if err != nil {
			return err
		}
		desired := make(map[authz.Principal]bool, len(users))
		members := make([]uuid.UUID, 0, len(userIDs))
		for _, userID := range userIDs {
			if userID == uuid.Nil {
				return ErrInvalid
			}
			principal := authz.User(userID.String())
			if _, exists := desired[principal]; exists {
				continue
			}
			user, exists := users[userID]
			if !exists {
				return ErrInvalid
			}
			desired[principal] = user.Status == "active"
			members = append(members, userID)
		}
		if err := s.relationships.ReplaceGroupMembers(lockContext, id.String(), desired); err != nil {
			return err
		}
		sort.Slice(members, func(i, j int) bool { return members[i].String() < members[j].String() })
		result = fromRecord(record, members)
		return nil
	})
	return result, err
}

func (s *Service) Delete(ctx context.Context, actor authz.Principal, id uuid.UUID) error {
	if id == uuid.Nil {
		return ErrInvalid
	}
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		_, err := s.repository.GroupByID(lockContext, id)
		if errors.Is(err, db.ErrGroupNotFound) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if err := s.relationships.DeleteGroupRelationships(lockContext, id.String()); err != nil {
			return err
		}
		return s.repository.DeleteGroup(lockContext, id)
	})
}

func (s *Service) memberIDs(ctx context.Context, id uuid.UUID) ([]uuid.UUID, error) {
	members, err := s.relationships.ListGroupMembers(ctx, id.String())
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, 0, len(members))
	for _, member := range members {
		parsed, err := uuid.Parse(member.ID)
		if err != nil || member.Kind != authz.PrincipalUser {
			return nil, ErrInconsistent
		}
		ids = append(ids, parsed)
	}
	return ids, nil
}

func normalize(name, description string) (string, string, error) {
	name, description = strings.TrimSpace(name), strings.TrimSpace(description)
	if name == "" || strings.ContainsRune(name, '\x00') || strings.ContainsRune(description, '\x00') || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 200 || utf8.RuneCountInString(description) > 1000 {
		return "", "", ErrInvalid
	}
	return name, description, nil
}

func fromRecord(record db.GroupRecord, memberIDs []uuid.UUID) Group {
	if memberIDs == nil {
		memberIDs = []uuid.UUID{}
	}
	return Group{ID: record.ID, Name: record.Name, Description: record.Description, CreatedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt, MemberIDs: memberIDs}
}

var _ Repository = (*db.Pool)(nil)
