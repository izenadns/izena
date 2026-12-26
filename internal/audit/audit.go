// Package audit owns the secret-free administrative audit boundary.
// It accepts typed event inputs and a small allowlist of display metadata. It
// never serializes request bodies, credentials, or upstream responses.
package audit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

var (
	ErrInvalidEvent      = errors.New("invalid audit event")
	ErrInvalidCursor     = errors.New("invalid audit cursor")
	ErrAuditUnavailable  = errors.New("audit service unavailable")
	ErrAuditFinalization = errors.New("audit finalization failed")
)

type Status string

const (
	StatusStarted   Status = "started"
	StatusSucceeded Status = "succeeded"
	StatusFailed    Status = "failed"
)

// Action is the finite operation taxonomy accepted by audit writers.
type Action string

const (
	ActionUserCreate                  Action = "user.create"
	ActionUserUpdate                  Action = "user.update"
	ActionUserResetPassword           Action = "user.reset_password"
	ActionUserDisable                 Action = "user.disable"
	ActionUserEnable                  Action = "user.enable"
	ActionUserDelete                  Action = "user.delete"
	ActionPasswordChange              Action = "auth.password_change"
	ActionEnvironmentCreate           Action = "environment.create"
	ActionEnvironmentUpdate           Action = "environment.update"
	ActionEnvironmentDelete           Action = "environment.delete"
	ActionGlobalServiceAccountCreate  Action = "identity.service_account.create"
	ActionGlobalServiceAccountUpdate  Action = "identity.service_account.update"
	ActionGlobalServiceAccountEnable  Action = "identity.service_account.enable"
	ActionGlobalServiceAccountDisable Action = "identity.service_account.disable"
	ActionGlobalServiceAccountDelete  Action = "identity.service_account.delete"
	ActionGroupCreate                 Action = "identity.group.create"
	ActionGroupUpdate                 Action = "identity.group.update"
	ActionGroupDelete                 Action = "identity.group.delete"
	ActionGroupMembersReplace         Action = "identity.group_members.replace"
	ActionGlobalAdminGrant            Action = "identity.global_admin.grant"
	ActionGlobalAdminRevoke           Action = "identity.global_admin.revoke"
	ActionEnvironmentGrantCreate      Action = "access.grant.create"
	ActionEnvironmentGrantUpdate      Action = "access.grant.update"
	ActionEnvironmentGrantDelete      Action = "access.grant.delete"
	ActionTokenCreate                 Action = "service_account_token.create"
	ActionTokenEnable                 Action = "service_account_token.enable"
	ActionTokenDisable                Action = "service_account_token.disable"
	ActionTokenDelete                 Action = "service_account_token.delete"
	ActionPersonalTokenCreate         Action = "personal_token.create"
	ActionPersonalTokenGrantsReplace  Action = "personal_token.grants.replace"
	ActionPersonalTokenEnable         Action = "personal_token.enable"
	ActionPersonalTokenDisable        Action = "personal_token.disable"
	ActionPersonalTokenDelete         Action = "personal_token.delete"
	ActionServerCreate                Action = "server.create"
	ActionServerUpdate                Action = "server.update"
	ActionServerTest                  Action = "server.test"
	ActionServerDetach                Action = "server.detach"
	ActionZoneCreate                  Action = "zone.create"
	ActionZoneUpdate                  Action = "zone.update"
	ActionZoneDelete                  Action = "zone.delete"
	ActionRecordCreate                Action = "record.create"
	ActionRecordUpdate                Action = "record.update"
	ActionRecordDelete                Action = "record.delete"
	ActionRRsetReplace                Action = "rrset.replace"
	ActionRRsetDelete                 Action = "rrset.delete"
	ActionDNSSECUpdate                Action = "dnssec.update"
	ActionZoneRectify                 Action = "zone.rectify"
	ActionZoneNotify                  Action = "zone.notify"
	ActionZoneAXFR                    Action = "zone.axfr"
	ActionSessionLogout               Action = "session.logout"
)

type Details map[string]string

var detailFields = []string{
	"credential_id", "principal_kind",
	"environment_name", "environment_id",
	"user_id", "user_email", "display_name", "user_name",
	"actor_id", "actor_name", "actor_email", "service_account_name", "service_account_id", "token_id",
	"group_id", "group_name",
	"server_id", "server_name", "server_provider", "endpoint_id", "operation", "storage_confirmed",
	"resource_name", "zone_name", "zone_kind", "zone_id", "rrset_name", "rrset_type", "record_id", "record_name", "record_type",
	"enabled", "status", "outcome", "error_code", "error_detail", "upstream_status", "test_code",
}

// boundedDetails selects the display fields explicitly populated by audit
// producers. Producers must never supply credentials or whole request/response
// objects. Connectors supply sanitized upstream rejection details.
func boundedDetails(input map[string]string) Details {
	result := make(Details)
	for _, key := range detailFields {
		if value, ok := input[key]; ok && len(value) <= 2048 && safeAuditText(value) {
			result[key] = value
		}
	}
	return result
}

func safeAuditText(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n")
}

func boundedAuditText(value string, maxLength int) bool {
	return utf8.RuneCountInString(value) <= maxLength && safeAuditText(value)
}

func safeAuditErrorCode(value string) bool {
	if len(value) == 0 || len(value) > 100 || !safeAuditText(value) {
		return false
	}
	for _, character := range value {
		if character != '_' && (character < 'a' || character > 'z') && (character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func (d Details) json() json.RawMessage {
	value, _ := json.Marshal(boundedDetails(d))
	return value
}

type Event struct {
	ID            uuid.UUID
	EnvironmentID *uuid.UUID
	ActorKind     string
	ActorID       *uuid.UUID
	Action        Action
	ResourceType  string
	ResourceID    string
	ServerID      *uuid.UUID
	ZoneID        string
	RRsetName     string
	RRsetType     string
	Status        Status
	RequestID     string
	Details       Details
	ErrorCode     string
	CreatedAt     time.Time
	CompletedAt   *time.Time
}

type Input struct {
	EnvironmentID *uuid.UUID
	Actor         authz.Principal
	Action        Action
	ResourceType  string
	ResourceID    string
	ServerID      *uuid.UUID
	ZoneID        string
	RRsetName     string
	RRsetType     string
	RequestID     string
	Details       map[string]string
}

type Handle struct {
	ID        uuid.UUID
	RequestID string
}

// Completion supplies outcome details and identifiers learned after an
// operation starts. Previously captured identifiers remain unchanged.
type Completion struct {
	EnvironmentID *uuid.UUID
	ServerID      *uuid.UUID
	ZoneID        string
	ResourceID    string
	Details       map[string]string
}

type requestMarkerKey struct{}

type requestMarker struct {
	recorded    atomic.Bool
	target      atomic.Pointer[requestTarget]
	errorDetail atomic.Pointer[string]
}

type requestTarget struct {
	resourceID, zoneID, rrsetName, rrsetType string
	details                                  Details
}

// WithRequestMarker attaches a marker used by transport middleware to avoid
// appending a second fallback event after an application-owned audit writer
// has already recorded the request.
func WithRequestMarker(ctx context.Context) context.Context {
	if _, ok := ctx.Value(requestMarkerKey{}).(*requestMarker); ok {
		return ctx
	}
	return context.WithValue(ctx, requestMarkerKey{}, &requestMarker{})
}

// MarkRequestRecorded marks the current request as claimed by an audit owner.
// It is a no-op when the caller is outside a marked transport request.
func MarkRequestRecorded(ctx context.Context) {
	if marker, ok := ctx.Value(requestMarkerKey{}).(*requestMarker); ok {
		marker.recorded.Store(true)
	}
}

// RequestRecorded reports whether an audit owner already recorded the marked
// request.
func RequestRecorded(ctx context.Context) bool {
	marker, ok := ctx.Value(requestMarkerKey{}).(*requestMarker)
	return ok && marker.recorded.Load()
}

// SetRequestTarget preserves only the validated DNS identifiers for a failed
// request that did not reach the DNS service audit.
func SetRequestTarget(ctx context.Context, intent Input) {
	if marker, ok := ctx.Value(requestMarkerKey{}).(*requestMarker); ok {
		details := make(Details)
		for _, key := range []string{"zone_id", "zone_name", "record_id", "record_name", "record_type", "rrset_name", "rrset_type"} {
			if value, ok := intent.Details[key]; ok {
				details[key] = value
			}
		}
		marker.target.Store(&requestTarget{intent.ResourceID, intent.ZoneID, intent.RRsetName, intent.RRsetType, details})
	}
}

func (input *Input) ApplyRequestTarget(ctx context.Context) {
	if marker, ok := ctx.Value(requestMarkerKey{}).(*requestMarker); ok {
		if target := marker.target.Load(); target != nil {
			input.ResourceID, input.ZoneID = target.resourceID, target.zoneID
			input.RRsetName, input.RRsetType = target.rrsetName, target.rrsetType
			input.Details = target.details
		}
	}
}

// SetRequestErrorDetail stores the published problem detail for fallback auditing.
func SetRequestErrorDetail(ctx context.Context, detail string) {
	if marker, ok := ctx.Value(requestMarkerKey{}).(*requestMarker); ok {
		marker.errorDetail.Store(&detail)
	}
}

func RequestErrorDetail(ctx context.Context) string {
	if marker, ok := ctx.Value(requestMarkerKey{}).(*requestMarker); ok {
		if detail := marker.errorDetail.Load(); detail != nil {
			return *detail
		}
	}
	return ""
}

type Store interface {
	CreateAuditEvent(context.Context, db.AuditEventRecord) (db.AuditEventRecord, error)
	FinalizeAuditEvent(context.Context, uuid.UUID, db.AuditEventFinalization) (db.AuditEventRecord, error)
	EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error)
	ServerByID(context.Context, uuid.UUID) (db.ServerRecord, error)
	UserByID(context.Context, uuid.UUID) (db.UserRecord, error)
	GlobalServiceAccountByID(context.Context, uuid.UUID) (db.ServiceAccountRecord, error)
	GroupByID(context.Context, uuid.UUID) (db.GroupRecord, error)
	BeginLocked(context.Context) (*db.Transaction, error)
}

type QueryStore interface {
	Store
	ServerParents(context.Context, []uuid.UUID) (map[uuid.UUID]uuid.UUID, error)
	ListAuditEvents(context.Context, db.AuditEventFilter) ([]db.AuditEventRecord, error)
	ListAuditFilterChoices(context.Context, db.AuditFilterChoiceFilter) ([]db.AuditFilterChoiceRecord, error)
}

type Writer struct {
	store                Store
	now                  func() time.Time
	finalizationFailures atomic.Uint64
}

// NoteFinalizationFailure records an externally visible audit gap. The
// metrics registry exports this monotonic counter.
func (w *Writer) NoteFinalizationFailure() {
	if w != nil {
		w.finalizationFailures.Add(1)
	}
}

func (w *Writer) FinalizationFailureCount() uint64 {
	if w == nil {
		return 0
	}
	return w.finalizationFailures.Load()
}

func NewWriter(store Store) (*Writer, error) {
	if store == nil {
		return nil, ErrAuditUnavailable
	}
	return &Writer{store: store, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (w *Writer) Start(ctx context.Context, input Input) (Handle, error) {
	event, err := w.Record(ctx, input, StatusStarted, "")
	if err != nil {
		return Handle{}, err
	}
	return Handle{ID: event.ID, RequestID: event.RequestID}, nil
}

// BeginLockedTransaction waits for the shared mutation lock without
// consuming an application pool connection, then starts the transaction on the
// lock-owning connection. This keeps transactional mutation waiters from
// starving the pool while another mutation is still using the lock.
func (w *Writer) BeginLockedTransaction(ctx context.Context) (*db.Transaction, error) {
	return w.store.BeginLocked(ctx)
}

// snapshotInput preserves the names of actors and targets even after deletion.
// Server metadata stays within the requested environment.
func snapshotInput(ctx context.Context, resolver Store, input Input) (Input, error) {
	details := make(map[string]string, len(input.Details)+12)
	for key, value := range input.Details {
		details[key] = value
	}
	resourceKind := input.ResourceType
	resourceID, resourceErr := uuid.Parse(input.ResourceID)
	switch resourceKind {
	case "global_administrator":
		switch kind := details["principal_kind"]; kind {
		case string(authz.PrincipalUser), string(authz.PrincipalGroup), string(authz.PrincipalServiceAccount):
			resourceKind = kind
		default:
			resourceKind = ""
		}
	case "service_account_token":
		// Creation identifies the owning account. Later token operations carry
		// the token ID and provide its account in the selected request details.
		if resourceErr == nil && resourceID != uuid.Nil {
			resourceKind = "service_account"
			if accountID := details["service_account_id"]; accountID != "" {
				resourceID, resourceErr = uuid.Parse(accountID)
			}
		}
	}
	validResource := resourceErr == nil && resourceID != uuid.Nil
	if validResource {
		switch resourceKind {
		case "environment":
			if input.EnvironmentID == nil {
				input.EnvironmentID = &resourceID
			}
		case "server":
			if input.ServerID == nil {
				input.ServerID = &resourceID
			}
		}
	}
	if input.EnvironmentID != nil {
		environment, err := resolver.EnvironmentByID(ctx, *input.EnvironmentID)
		switch {
		case err != nil && !errors.Is(err, db.ErrEnvironmentNotFound):
			return input, errors.Join(ErrAuditUnavailable, err)
		case err == nil:
			details["environment_id"] = environment.ID.String()
			details["environment_name"] = environment.Name
			if validResource && resourceKind == "environment" && resourceID == *input.EnvironmentID {
				details["resource_name"] = environment.Name
			}
		}
	}
	if input.ServerID != nil {
		server, err := resolver.ServerByID(ctx, *input.ServerID)
		switch {
		case err != nil && !errors.Is(err, db.ErrServerNotFound):
			return input, errors.Join(ErrAuditUnavailable, err)
		case err == nil && (input.EnvironmentID == nil || server.EnvironmentID == *input.EnvironmentID):
			details["server_id"] = server.ID.String()
			details["server_name"] = server.Name
			details["server_provider"] = server.ProviderID
			if validResource && resourceKind == "server" && resourceID == *input.ServerID {
				details["resource_name"] = server.Name
			}
		}
	}
	if actorID := input.Actor.ID; actorID != uuid.Nil {
		details["actor_id"] = actorID.String()
		switch input.Actor.Kind {
		case authz.PrincipalUser:
			if user, err := resolver.UserByID(ctx, actorID); err == nil {
				details["actor_name"] = user.DisplayName
				details["actor_email"] = user.Email
			}
		case authz.PrincipalServiceAccount:
			if account, err := resolver.GlobalServiceAccountByID(ctx, actorID); err == nil {
				details["actor_name"] = account.Name
			}
		}
	}
	if validResource {
		switch resourceKind {
		case "user":
			if user, lookupErr := resolver.UserByID(ctx, resourceID); lookupErr == nil {
				details["user_id"] = user.ID.String()
				details["user_name"] = user.DisplayName
				details["user_email"] = user.Email
				details["resource_name"] = user.DisplayName
			}
		case "service_account":
			if account, lookupErr := resolver.GlobalServiceAccountByID(ctx, resourceID); lookupErr == nil {
				details["service_account_id"] = account.ID.String()
				details["service_account_name"] = account.Name
				details["resource_name"] = account.Name
			}
		case "group":
			if group, lookupErr := resolver.GroupByID(ctx, resourceID); lookupErr == nil {
				details["group_id"] = group.ID.String()
				details["group_name"] = group.Name
				details["resource_name"] = group.Name
			}
		}
	}
	input.Details = details
	return input, nil
}

func (w *Writer) Finalize(ctx context.Context, handle Handle, status Status, errorCode string, completion Completion) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(ErrAuditUnavailable, err)
	}
	if handle.ID == uuid.Nil || handle.RequestID == "" || (status != StatusSucceeded && status != StatusFailed) {
		return ErrInvalidEvent
	}
	if completion.EnvironmentID != nil && *completion.EnvironmentID == uuid.Nil || completion.ServerID != nil && *completion.ServerID == uuid.Nil ||
		!boundedAuditText(completion.ZoneID, 255) || !boundedAuditText(completion.ResourceID, 255) {
		return ErrInvalidEvent
	}
	var code *string
	if safeAuditErrorCode(errorCode) {
		code = &errorCode
	}
	if _, err := w.store.FinalizeAuditEvent(ctx, handle.ID, db.AuditEventFinalization{
		Status: string(status), Details: Details(completion.Details).json(), ErrorCode: code, CompletedAt: w.now(),
		EnvironmentID: completion.EnvironmentID, ServerID: completion.ServerID, ZoneID: optionalText(completion.ZoneID),
		ResourceID: optionalText(completion.ResourceID),
	}); err != nil {
		return errors.Join(ErrAuditFinalization, err)
	}
	return nil
}

func (w *Writer) Record(ctx context.Context, input Input, status Status, errorCode string) (Event, error) {
	if err := ctx.Err(); err != nil {
		return Event{}, errors.Join(ErrAuditUnavailable, err)
	}
	if input.Action == "" || input.ResourceType == "" || input.RequestID == "" ||
		!boundedAuditText(string(input.Action), 100) || !boundedAuditText(input.ResourceType, 100) ||
		!boundedAuditText(input.ResourceID, 255) || !boundedAuditText(input.ZoneID, 255) ||
		!boundedAuditText(input.RRsetName, 255) || !boundedAuditText(input.RRsetType, 64) ||
		!boundedAuditText(input.RequestID, 128) || (status != StatusStarted && status != StatusSucceeded && status != StatusFailed) {
		return Event{}, ErrInvalidEvent
	}
	if !knownAction(input.Action) {
		return Event{}, ErrInvalidEvent
	}
	actorKind, actorID, err := actorFields(input.Actor)
	if err != nil {
		return Event{}, err
	}
	input, err = snapshotInput(ctx, w.store, input)
	if err != nil {
		return Event{}, err
	}
	if input.Actor.CredentialID != uuid.Nil {
		input.Details["credential_id"] = input.Actor.CredentialID.String()
	}
	if input.ServerID != nil {
		input.Details["server_id"] = input.ServerID.String()
	}
	details := Details(input.Details).json()
	id := uuid.New()
	createdAt := w.now()
	var completedAt *time.Time
	if status != StatusStarted {
		completedAt = &createdAt
	}
	var code *string
	if safeAuditErrorCode(errorCode) {
		code = &errorCode
	}
	record, err := w.store.CreateAuditEvent(ctx, db.AuditEventRecord{
		ID: id, EnvironmentID: input.EnvironmentID, ActorKind: actorKind, ActorID: actorID, Action: string(input.Action), ResourceType: input.ResourceType,
		ResourceID: optionalText(input.ResourceID), ServerID: input.ServerID, ZoneID: optionalText(input.ZoneID), RRsetName: optionalText(input.RRsetName), RRsetType: optionalText(input.RRsetType),
		Status: string(status), RequestID: input.RequestID, Details: details, ErrorCode: code, CreatedAt: createdAt, CompletedAt: completedAt,
	})
	if err != nil {
		return Event{}, errors.Join(ErrAuditUnavailable, err)
	}
	MarkRequestRecorded(ctx)
	return eventFromRecord(record), nil
}

func knownAction(action Action) bool {
	switch action {
	case ActionUserCreate,
		ActionUserUpdate,
		ActionUserResetPassword,
		ActionUserDisable,
		ActionUserEnable,
		ActionUserDelete,
		ActionPasswordChange,
		ActionEnvironmentCreate,
		ActionEnvironmentUpdate,
		ActionEnvironmentDelete,
		ActionGlobalServiceAccountCreate,
		ActionGlobalServiceAccountUpdate,
		ActionGlobalServiceAccountEnable,
		ActionGlobalServiceAccountDisable,
		ActionGlobalServiceAccountDelete,
		ActionGroupCreate,
		ActionGroupUpdate,
		ActionGroupDelete,
		ActionGroupMembersReplace,
		ActionGlobalAdminGrant,
		ActionGlobalAdminRevoke,
		ActionEnvironmentGrantCreate,
		ActionEnvironmentGrantUpdate,
		ActionEnvironmentGrantDelete,
		ActionTokenCreate,
		ActionTokenEnable,
		ActionTokenDisable,
		ActionTokenDelete,
		ActionPersonalTokenCreate,
		ActionPersonalTokenGrantsReplace,
		ActionPersonalTokenEnable,
		ActionPersonalTokenDisable,
		ActionPersonalTokenDelete,
		ActionServerCreate,
		ActionServerUpdate,
		ActionServerTest,
		ActionServerDetach,
		ActionZoneCreate,
		ActionZoneUpdate,
		ActionZoneDelete,
		ActionRecordCreate,
		ActionRecordUpdate,
		ActionRecordDelete,
		ActionRRsetReplace,
		ActionRRsetDelete,
		ActionDNSSECUpdate,
		ActionZoneRectify,
		ActionZoneNotify,
		ActionZoneAXFR,
		ActionSessionLogout:
		return true
	default:
		return false
	}
}

func actorFields(principal authz.Principal) (string, *uuid.UUID, error) {
	if principal.Kind == authz.PrincipalSystem && principal.ID == uuid.Nil && principal.CredentialID == uuid.Nil {
		return "system", nil, nil
	}
	if principal.ID == uuid.Nil || principal.Kind != authz.PrincipalUser && principal.Kind != authz.PrincipalServiceAccount {
		return "", nil, ErrInvalidEvent
	}
	return string(principal.Kind), &principal.ID, nil
}

func optionalText(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func eventFromRecord(record db.AuditEventRecord) Event {
	errorCode := valueOrEmpty(record.ErrorCode)
	if !safeAuditErrorCode(errorCode) {
		errorCode = ""
	}
	return Event{
		ID: record.ID, ActorKind: record.ActorKind, ActorID: record.ActorID,
		Action: Action(record.Action), ResourceType: record.ResourceType, ResourceID: valueOrEmpty(record.ResourceID),
		EnvironmentID: record.EnvironmentID, ServerID: record.ServerID, ZoneID: valueOrEmpty(record.ZoneID),
		RRsetName: valueOrEmpty(record.RRsetName), RRsetType: valueOrEmpty(record.RRsetType),
		Status: Status(record.Status), RequestID: record.RequestID, Details: decodeDetails(record.Details),
		ErrorCode: errorCode, CreatedAt: record.CreatedAt, CompletedAt: record.CompletedAt,
	}
}

func decodeDetails(value json.RawMessage) Details {
	result := Details{}
	_ = json.Unmarshal(value, &result)
	return boundedDetails(result)
}

func valueOrEmpty(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// EncodeCursor encodes the complete ordering key as an opaque continuation value.
// Its timestamp and UUID shape are validated when decoded.
func EncodeCursor(createdAt time.Time, id uuid.UUID) string {
	payload := createdAt.UTC().Format(time.RFC3339Nano) + "|" + id.String()
	return base64.RawURLEncoding.EncodeToString([]byte(payload))
}

func DecodeCursor(value string) (time.Time, uuid.UUID, error) {
	if value == "" || len(value) > 512 {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	parts := strings.Split(string(decoded), "|")
	if len(parts) != 2 {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	timestamp, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	id, err := uuid.Parse(parts[1])
	if err != nil || id == uuid.Nil {
		return time.Time{}, uuid.Nil, ErrInvalidCursor
	}
	return timestamp.UTC(), id, nil
}
