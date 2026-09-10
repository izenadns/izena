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
}

func NewService(store QueryStore, authorizer *authz.RequestAuthorizer) (*Service, error) {
	if store == nil || authorizer == nil {
		return nil, ErrAuditUnavailable
	}
	writer, err := NewWriter(store)
	if err != nil {
		return nil, err
	}
	return &Service{writer: writer, store: store, authorizer: authorizer}, nil
}

func (s *Service) Writer() *Writer {
	return s.writer
}

// List returns only events in the requested environment. Server reads authorize
// the environment rather than a live server tuple so detached-server history stays
// readable while still preventing cross-environment disclosure.
func (s *Service) List(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, filter Filter) (Page, error) {
	if err := s.authorizeEnvironmentHistory(ctx, actor, environmentID); err != nil {
		return Page{}, err
	}
	return s.list(ctx, filter, &environmentID)
}

func (s *Service) authorizeEnvironmentHistory(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) error {
	if environmentID == uuid.Nil {
		return ErrInvalidEvent
	}
	if err := s.authorizer.Authorize(ctx, actor, authz.PermissionViewEnvironment, authz.Environment(environmentID.String())); err != nil {
		return err
	}
	if _, err := s.store.EnvironmentByID(ctx, environmentID); errors.Is(err, db.ErrEnvironmentNotFound) {
		return authz.ErrNotFound
	} else if err != nil {
		return errors.Join(ErrAuditUnavailable, err)
	}
	return nil
}

// ListSystem returns events across all environments to a system administrator.
// Environment-scoped readers must use List so a missing environment filter can never
// accidentally become a global read.
func (s *Service) ListSystem(ctx context.Context, actor authz.Principal, filter Filter) (Page, error) {
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return Page{}, err
	}
	return s.list(ctx, filter, nil)
}

func (s *Service) list(ctx context.Context, filter Filter, environmentID *uuid.UUID) (Page, error) {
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
	query := databaseFilter(filter, environmentID)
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

func databaseFilter(filter Filter, environmentID *uuid.UUID) db.AuditEventFilter {
	return db.AuditEventFilter{
		EnvironmentID: environmentID, ServerID: filter.ServerID, ActorID: filter.ActorID, ActorKind: filter.ActorKind, Action: filter.Action,
		ResourceType: filter.ResourceType, Status: filter.Status, ZoneID: filter.ZoneID, Query: filter.Query,
		CreatedAfter: filter.CreatedAfter, CreatedBefore: filter.CreatedBefore,
	}
}
