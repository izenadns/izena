package audit

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type Filter struct {
	ServerID      *uuid.UUID
	ActorID       *uuid.UUID
	ActorKind     string
	Action        string
	ResourceType  string
	Status        string
	ZoneID        string
	Query         string
	CreatedAfter  *time.Time
	CreatedBefore *time.Time
	Cursor        string
	Limit         int
}

type Page struct {
	Items      []Event
	NextCursor string
}

type Service struct {
	writer     *Writer
	store      QueryStore
	authorizer *authz.RequestAuthorizer
	paths      authz.EnvironmentPathLister
}

func NewService(store QueryStore, authorizer *authz.RequestAuthorizer, paths authz.EnvironmentPathLister) (*Service, error) {
	if store == nil || authorizer == nil || paths == nil {
		return nil, ErrAuditUnavailable
	}
	writer, err := NewWriter(store)
	if err != nil {
		return nil, err
	}
	return &Service{writer: writer, store: store, authorizer: authorizer, paths: paths}, nil
}

func (s *Service) Writer() *Writer {
	return s.writer
}

// List returns only events in the requested environment. Whole-environment reads
// authorize the environment rather than a live server tuple so detached-server
// history stays readable; scoped reads restrict results to live authorized servers
// and zones.
func (s *Service) List(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, filter Filter) (Page, error) {
	scope, err := s.authorizeEnvironmentHistory(ctx, actor, environmentID)
	if err != nil {
		return Page{}, err
	}
	return s.list(ctx, filter, &environmentID, scope)
}

// ListServer returns audit events for one server in an environment. Whole-environment
// readers may inspect detached-server history; scoped readers must hold live access on
// the target server (directly or via at least one zone on that server).
func (s *Service) ListServer(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, filter Filter) (Page, error) {
	scope, err := s.authorizeEnvironmentHistory(ctx, actor, environmentID)
	if err != nil {
		return Page{}, err
	}
	if serverID == uuid.Nil {
		return Page{}, ErrInvalidEvent
	}
	if _, visible := scope[serverID]; scope != nil && !visible {
		return Page{}, authz.ErrForbidden
	}
	filter.ServerID = &serverID
	return s.list(ctx, filter, &environmentID, scope)
}

func (s *Service) authorizeEnvironmentHistory(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) (db.EnvironmentTargets, error) {
	readScope, err := s.authorizer.AuthorizeEnvironmentView(ctx, actor, environmentID, s.paths)
	if errors.Is(err, authz.ErrInvalidResource) {
		return nil, ErrInvalidEvent
	} else if err != nil {
		return nil, err
	}
	targets, err := readScope.Resolve(ctx, environmentID, s.store.ServerParents)
	if errors.Is(err, authz.ErrForbidden) {
		return nil, err
	}
	if err != nil {
		return nil, errors.Join(ErrAuditUnavailable, err)
	}
	if _, err := s.store.EnvironmentByID(ctx, environmentID); errors.Is(err, db.ErrEnvironmentNotFound) {
		return nil, authz.ErrNotFound
	} else if err != nil {
		return nil, errors.Join(ErrAuditUnavailable, err)
	}
	return targets, nil
}

// ListSystem returns events across all environments to a system administrator.
// Environment-scoped readers must use List so a missing environment filter can never
// accidentally become a global read.
func (s *Service) ListSystem(ctx context.Context, actor authz.Principal, filter Filter) (Page, error) {
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return Page{}, err
	}
	return s.list(ctx, filter, nil, nil)
}

func (s *Service) list(ctx context.Context, filter Filter, environmentID *uuid.UUID, scope db.EnvironmentTargets) (Page, error) {
	filter, err := normalizeFilter(filter)
	if err != nil {
		return Page{}, err
	}
	limit := filter.Limit
	if limit == 0 {
		limit = 20
	}
	if limit < 1 || limit > 100 {
		return Page{}, ErrInvalidEvent
	}
	var beforeTime *time.Time
	var beforeID *uuid.UUID
	if filter.Cursor != "" {
		decodedTime, decodedID, err := DecodeCursor(filter.Cursor)
		if err != nil {
			return Page{}, err
		}
		beforeTime, beforeID = &decodedTime, &decodedID
	}
	query := databaseFilter(filter, environmentID, scope)
	query.BeforeTime, query.BeforeID, query.Limit = beforeTime, beforeID, limit+1
	rows, err := s.store.ListAuditEvents(ctx, query)
	if err != nil {
		return Page{}, errors.Join(ErrAuditUnavailable, err)
	}
	page := Page{Items: make([]Event, 0, min(len(rows), limit))}
	for index, row := range rows {
		if index >= limit {
			page.NextCursor = EncodeCursor(rows[limit-1].CreatedAt, rows[limit-1].ID)
			break
		}
		page.Items = append(page.Items, eventFromRecord(row))
	}
	return page, nil
}

func normalizeFilter(filter Filter) (Filter, error) {
	if !boundedAuditText(filter.Action, 100) || !boundedAuditText(filter.ResourceType, 100) ||
		!boundedAuditText(filter.ZoneID, 255) || !boundedAuditText(filter.Query, 200) || !validFilterStatus(filter.Status) {
		return Filter{}, ErrInvalidEvent
	}
	if filter.ServerID != nil && *filter.ServerID == uuid.Nil || filter.ActorID != nil && *filter.ActorID == uuid.Nil {
		return Filter{}, ErrInvalidEvent
	}
	if filter.ActorKind != "" && filter.ActorKind != "user" && filter.ActorKind != "service_account" && filter.ActorKind != "system" || filter.ActorID != nil && (filter.ActorKind == "" || filter.ActorKind == "system") {
		return Filter{}, ErrInvalidEvent
	}
	if filter.CreatedAfter != nil && filter.CreatedBefore != nil && !filter.CreatedAfter.Before(*filter.CreatedBefore) {
		return Filter{}, ErrInvalidEvent
	}
	if filter.Action != "" && strings.TrimSpace(filter.Action) == "" || filter.ResourceType != "" && strings.TrimSpace(filter.ResourceType) == "" || filter.ZoneID != "" && strings.TrimSpace(filter.ZoneID) == "" || filter.Query != "" && strings.TrimSpace(filter.Query) == "" {
		return Filter{}, ErrInvalidEvent
	}
	filter.Query = strings.TrimSpace(filter.Query)
	return filter, nil
}

func validFilterStatus(value string) bool {
	return value == "" || value == string(StatusStarted) || value == string(StatusSucceeded) || value == string(StatusFailed)
}

func databaseFilter(filter Filter, environmentID *uuid.UUID, scope db.EnvironmentTargets) db.AuditEventFilter {
	return db.AuditEventFilter{
		EnvironmentID: environmentID, Scope: scope, ServerID: filter.ServerID, ActorID: filter.ActorID, ActorKind: filter.ActorKind, Action: filter.Action,
		ResourceType: filter.ResourceType, Status: filter.Status, ZoneID: filter.ZoneID, Query: filter.Query,
		CreatedAfter: filter.CreatedAfter, CreatedBefore: filter.CreatedBefore,
	}
}
