// Package group owns global directory groups and their OpenFGA membership
// tuples. Groups are never scoped to an environment; environment roles are
// grants on the group userset and are managed by the access API.
package group

import (
	"bytes"
	"context"
	"errors"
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

const (
	DefaultPageSize = 50
	MaxPageSize     = 100
	MaxSearchLength = 128
)

var (
	ErrInvalid  = errors.New("invalid group")
	ErrNotFound = db.ErrGroupNotFound
	ErrConflict = db.ErrGroupConflict
)

type Group struct {
	db.GroupRecord
	MemberIDs []uuid.UUID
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
	UsersByIDs(context.Context, []uuid.UUID) ([]db.UserRecord, error)
}

type Relationships interface {
	ListGroupMembers(context.Context, uuid.UUID) ([]authz.Principal, error)
	ReplaceGroupMembers(context.Context, uuid.UUID, map[authz.Principal]bool, bool) error
	DeleteGroupRelationships(context.Context, uuid.UUID) error
}

type SystemAuthorizer interface {
	RequireGlobalAdministrator(context.Context, authz.Principal) error
}

type Service struct {
	repository    Repository
	relationships Relationships
	authorizer    SystemAuthorizer
	locker        locking.Locker
	canSignIn     func(db.UserRecord) bool
}

func NewService(repository Repository, relationships Relationships, authorizer SystemAuthorizer, locker locking.Locker, canSignIn func(db.UserRecord) bool) (*Service, error) {
	if repository == nil || relationships == nil || authorizer == nil || locker == nil || canSignIn == nil {
		return nil, ErrInvalid
	}
	return &Service{repository: repository, relationships: relationships, authorizer: authorizer, locker: locker, canSignIn: canSignIn}, nil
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
	record, err := s.authorizedGroup(ctx, actor, id)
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
	if len(users) != len(value.MemberIDs) {
		return nil, db.ErrUserNotFound
	}
	return users, nil
}

func (s *Service) Update(ctx context.Context, actor authz.Principal, id uuid.UUID, name, description *string) (Group, error) {
	if id == uuid.Nil || name == nil && description == nil {
		return Group{}, ErrInvalid
	}
	var result Group
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		current, err := s.authorizedGroup(lockContext, actor, id)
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
		if err != nil {
			return err
		}
		result = fromRecord(updated, ids)
		return nil
	})
	return result, err
}

func (s *Service) SetMembers(ctx context.Context, actor authz.Principal, id uuid.UUID, userIDs []uuid.UUID) (Group, error) {
	if id == uuid.Nil || len(userIDs) > authz.MaxGroupMembers {
		return Group{}, ErrInvalid
	}
	var result Group
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		record, err := s.authorizedGroup(lockContext, actor, id)
		if err != nil {
			return err
		}
		members := slices.Compact(slices.SortedFunc(slices.Values(userIDs), func(left, right uuid.UUID) int {
			return bytes.Compare(left[:], right[:])
		}))
		users, err := s.repository.UsersByIDs(lockContext, members)
		if err != nil {
			return err
		}
		if len(users) != len(members) || slices.Contains(members, uuid.Nil) {
			return ErrInvalid
		}
		desired := make(map[authz.Principal]bool, len(members))
		hasUsableMember := false
		for _, user := range users {
			desired[authz.User(user.ID)] = user.Status == "active"
			hasUsableMember = hasUsableMember || s.canSignIn(user)
		}
		if err := s.relationships.ReplaceGroupMembers(lockContext, id, desired, hasUsableMember); err != nil {
			return err
		}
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
		if _, err := s.authorizedGroup(lockContext, actor, id); err != nil {
			return err
		}
		if err := s.relationships.DeleteGroupRelationships(lockContext, id); err != nil {
			return err
		}
		return s.repository.DeleteGroup(lockContext, id)
	})
}

func (s *Service) authorizedGroup(ctx context.Context, actor authz.Principal, id uuid.UUID) (db.GroupRecord, error) {
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return db.GroupRecord{}, err
	}
	return s.repository.GroupByID(ctx, id)
}

func (s *Service) memberIDs(ctx context.Context, id uuid.UUID) ([]uuid.UUID, error) {
	members, err := s.relationships.ListGroupMembers(ctx, id)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, 0, len(members))
	for _, member := range members {
		ids = append(ids, member.ID)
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
	return Group{GroupRecord: record, MemberIDs: memberIDs}
}

var _ Repository = (*db.Pool)(nil)
