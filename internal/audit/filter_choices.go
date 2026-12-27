package audit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type ChoiceDimension string

const (
	ChoiceActor  ChoiceDimension = "actor"
	ChoiceAction ChoiceDimension = "action"
	ChoiceParent ChoiceDimension = "parent"
	ChoiceStatus ChoiceDimension = "status"
)

type ChoiceFilter struct {
	Dimension ChoiceDimension
	Filter    Filter
	Cursor    string
	Limit     int
}

type FilterChoice struct {
	Value string
	Label string
}

type FilterChoicePage struct {
	Items      []FilterChoice
	NextCursor string
}

// FilterChoices shares the event-list authorization boundary.
func (s *Service) FilterChoices(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, filter ChoiceFilter) (FilterChoicePage, error) {
	scope, err := s.authorizeEnvironmentHistory(ctx, actor, environmentID)
	if err != nil {
		return FilterChoicePage{}, err
	}
	return s.filterChoices(ctx, filter, &environmentID, scope)
}

func (s *Service) SystemFilterChoices(ctx context.Context, actor authz.Principal, filter ChoiceFilter) (FilterChoicePage, error) {
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return FilterChoicePage{}, err
	}
	return s.filterChoices(ctx, filter, nil, nil)
}

func (s *Service) filterChoices(ctx context.Context, filter ChoiceFilter, environmentID *uuid.UUID, scope db.EnvironmentTargets) (FilterChoicePage, error) {
	if !validChoiceDimension(filter.Dimension) {
		return FilterChoicePage{}, ErrInvalidEvent
	}
	limit := filter.Limit
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 100 {
		return FilterChoicePage{}, ErrInvalidEvent
	}
	normalized, err := normalizeFilter(filter.Filter)
	if err != nil {
		return FilterChoicePage{}, err
	}
	after := ""
	if filter.Cursor != "" {
		after, err = decodeChoiceCursor(filter.Cursor, filter.Dimension)
		if err != nil {
			return FilterChoicePage{}, err
		}
	}
	rows, err := s.store.ListAuditFilterChoices(ctx, db.AuditFilterChoiceFilter{
		Filter: databaseFilter(normalized, environmentID, scope), Dimension: string(filter.Dimension),
		AfterValue: after, Limit: limit + 1,
	})
	if err != nil {
		return FilterChoicePage{}, errors.Join(ErrAuditUnavailable, err)
	}
	page := FilterChoicePage{Items: make([]FilterChoice, 0, min(len(rows), limit))}
	for index, row := range rows {
		if !validChoiceValue(filter.Dimension, row.Value) {
			return FilterChoicePage{}, ErrAuditUnavailable
		}
		if index >= limit {
			page.NextCursor = encodeChoiceCursor(filter.Dimension, rows[limit-1].Value)
			break
		}
		page.Items = append(page.Items, FilterChoice{Value: row.Value, Label: filterChoiceLabel(filter.Dimension, row)})
	}
	return page, nil
}

func validChoiceDimension(value ChoiceDimension) bool {
	return value == ChoiceActor || value == ChoiceAction || value == ChoiceParent || value == ChoiceStatus
}

func validChoiceValue(dimension ChoiceDimension, value string) bool {
	if value == "" || !boundedAuditText(value, 100) || strings.TrimSpace(value) != value {
		return false
	}
	switch dimension {
	case ChoiceActor:
		if value == "system" {
			return true
		}
		kind, identifier, found := strings.Cut(value, ":")
		return found && (kind == "user" || kind == "service_account") && canonicalChoiceUUID(identifier)
	case ChoiceParent:
		_, err := ParseParent(value)
		return err == nil
	case ChoiceAction:
		return true
	case ChoiceStatus:
		return validFilterStatus(value)
	default:
		return false
	}
}

// ParseParent reads the stable kind:id value shared by filters and choice cursors.
func ParseParent(value string) (db.ParentRef, error) {
	kind, raw, _ := strings.Cut(value, ":")
	id, err := uuid.Parse(raw)
	parent := db.ParentRef{Kind: kind, ID: id}
	if err != nil || id.String() != raw || !parent.Valid() {
		return db.ParentRef{}, ErrInvalidEvent
	}
	return parent, nil
}

func canonicalChoiceUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

type choiceCursor struct {
	Dimension ChoiceDimension `json:"dimension"`
	Value     string          `json:"value"`
}

func encodeChoiceCursor(dimension ChoiceDimension, value string) string {
	payload, _ := json.Marshal(choiceCursor{Dimension: dimension, Value: value})
	return base64.RawURLEncoding.EncodeToString(payload)
}

func decodeChoiceCursor(value string, dimension ChoiceDimension) (string, error) {
	if len(value) > 512 {
		return "", ErrInvalidCursor
	}
	payload, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return "", ErrInvalidCursor
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var cursor choiceCursor
	if err := decoder.Decode(&cursor); err != nil || cursor.Dimension != dimension || !validChoiceValue(cursor.Dimension, cursor.Value) {
		return "", ErrInvalidCursor
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return "", ErrInvalidCursor
	}
	return cursor.Value, nil
}

func filterChoiceLabel(dimension ChoiceDimension, row db.AuditFilterChoiceRecord) string {
	if dimension == ChoiceStatus {
		return strings.ToUpper(row.Value[:1]) + row.Value[1:]
	}
	if dimension == ChoiceActor && row.Value == "system" {
		return "System"
	}
	name, email := strings.TrimSpace(row.Name), strings.TrimSpace(row.Email)
	if utf8.RuneCountInString(row.Name) > 512 || !safeAuditText(row.Name) {
		name = ""
	}
	if utf8.RuneCountInString(row.Email) > 512 || !safeAuditText(row.Email) {
		email = ""
	}
	if dimension == ChoiceParent {
		email = ""
	}
	if name != "" && email != "" && name != email && utf8.RuneCountInString(name)+utf8.RuneCountInString(email)+3 <= 1024 {
		return name + " (" + email + ")"
	}
	if name != "" {
		return name
	}
	if email != "" {
		return email
	}
	return row.Value
}
