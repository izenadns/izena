// Package dns contains the application service for live authoritative DNS
// reads. It deliberately has no persistence of zone or record state.
package dns

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/providerlimit"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
)

var (
	ErrZoneReadBusy          = db.ErrZoneReadBusy
	ErrZoneInput             = errors.New("invalid zone input")
	ErrServerNotFound        = errors.New("upstream DNS server not found")
	ErrZoneNotFound          = errors.New("upstream DNS zone not found")
	ErrZoneConflict          = errors.New("upstream DNS zone conflicts with existing state")
	ErrZoneUnsupported       = errors.New("upstream DNS zone is unsupported")
	ErrZoneMalformed         = errors.New("upstream DNS zone response was malformed")
	ErrZoneValidation        = errors.New("upstream DNS rejected the zone request")
	ErrZoneAuthentication    = errors.New("upstream DNS authentication failed")
	ErrZoneTimeout           = errors.New("upstream DNS zone request timed out")
	ErrZoneUnavailable       = errors.New("upstream DNS zone service unavailable")
	ErrZoneDependency        = errors.New("upstream DNS zone dependency unavailable")
	ErrZoneMutationUncertain = errors.New("upstream DNS zone mutation outcome is uncertain")
)

type Zone = server.Zone

// DNSSEC is the stable, high-level DNSSEC projection exposed by the API. It
// contains public key metadata only; private key material and low-level
// cryptokey operations remain behind the upstream DNS adapter.
type DNSSEC = connector.DNSSEC

type RRset = connector.RRset

type Record = connector.Record

type Comment = connector.Comment

type serverClientProvider interface {
	WithZoneWrite(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string, authz.Relation, func(context.Context, server.WriteTarget) error) error
	InvalidateZoneReads(context.Context, uuid.UUID, string)
	PrepareZoneLifecycle(context.Context, authz.Principal, uuid.UUID, uuid.UUID, bool) (server.ZoneLifecycle, error)
	GetDNSSEC(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.DNSSEC, error)
	GetZoneSettings(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneSettings, error)
	ClientForZoneMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneMutator, error)
	ClientForZoneAdministration(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneMutator, error)
	ListZones(context.Context, authz.Principal, uuid.UUID, uuid.UUID, connector.PageInput) (server.ZonePage, error)
	GetZone(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string, bool) (server.Zone, error)
	GetZoneMetadata(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (server.Zone, error)
}

type ZoneGrantCleaner interface {
	DeleteResourceGrants(context.Context, ...authz.Resource) (bool, error)
}

// DispatchStore commits a guard before a possible send and resolves it with
// the original audit event. It never stores the provider command.
type DispatchStore interface {
	BeginDNSDispatch(context.Context, uuid.UUID, uuid.UUID, db.DispatchKind, string) error
	SendDNSDeletion(context.Context, uuid.UUID) error
	FinishDNSDispatch(context.Context, uuid.UUID, db.DispatchOutcome, func(context.Context) error) error
}

type Service struct {
	editKey       secrets.MasterKey
	servers       serverClientProvider
	zoneGrants    ZoneGrantCleaner
	actionTimeout time.Duration
	audit         *audit.Writer
	dispatches    DispatchStore
}

type Options struct {
	EditKey secrets.MasterKey
	// ActionTimeout bounds every synchronous multi-request upstream DNS operation,
	// including zone actions and DNSSEC mutation readback.
	ActionTimeout time.Duration
	// Audit records mutation intent and the authoritative result.
	Audit *audit.Writer
	// ZoneGrantCleaner removes selected-zone grants before deletion.
	ZoneGrantCleaner ZoneGrantCleaner
	Dispatches       DispatchStore
}

const defaultActionTimeout = time.Minute

func NewService(servers serverClientProvider, opts Options) (*Service, error) {
	if servers == nil || opts.Audit == nil || opts.ZoneGrantCleaner == nil || opts.Dispatches == nil {
		return nil, ErrZoneDependency
	}
	if opts.ActionTimeout <= 0 {
		opts.ActionTimeout = defaultActionTimeout
	}
	return &Service{editKey: opts.EditKey, servers: servers, zoneGrants: opts.ZoneGrantCleaner, actionTimeout: opts.ActionTimeout, audit: opts.Audit, dispatches: opts.Dispatches}, nil
}

func (s *execution) finalizer(err error) func(context.Context) error {
	completion := s.completion
	status := audit.StatusSucceeded
	code := ""
	if err != nil {
		status = audit.StatusFailed
		code = auditErrorCode(err)
		if completion.Details == nil {
			completion.Details = make(map[string]string, 2)
		}
		if diagnostic := connector.ErrorDetail(err); diagnostic != "" {
			completion.Details["error_detail"] = diagnostic
		}
		if statusCode := connector.ErrorStatusCode(err); statusCode > 0 {
			completion.Details["upstream_status"] = strconv.Itoa(statusCode)
		}
	}
	finalize := func(ctx context.Context) error {
		return s.audit.Finalize(ctx, s.handle, status, code, completion)
	}
	if !s.dispatched {
		return finalize
	}
	outcome := db.DispatchApplied
	if errors.Is(err, ErrZoneMutationUncertain) {
		outcome = db.DispatchUncertain
	} else if err != nil {
		outcome = db.DispatchRejected
	}
	return func(ctx context.Context) error {
		return s.dispatches.FinishDNSDispatch(ctx, s.handle.ID, outcome, finalize)
	}
}

func auditErrorCode(err error) string {
	var deferred *providerlimit.Deferred
	switch {
	case errors.Is(err, ErrVersionRequired):
		return "dns_version_required"
	case errors.Is(err, ErrVersionMismatch):
		return "dns_version_mismatch"
	case errors.Is(err, ErrMemberConflict):
		return "dns_member_conflict"
	case errors.Is(err, ErrNotDispatched):
		return "dns_not_dispatched"
	case errors.Is(err, ErrZoneMutationUncertain):
		return "dns_provider_outcome_unknown"
	case errors.As(err, &deferred):
		if deferred.Upstream {
			return "provider_rate_limited"
		}
		return "provider_busy"
	case errors.Is(err, ErrZoneTimeout):
		return "dns_provider_timeout"
	case errors.Is(err, ErrZoneAuthentication):
		return "dns_provider_authentication"
	case errors.Is(err, ErrZoneNotFound):
		return "dns_provider_not_found"
	case errors.Is(err, ErrZoneConflict):
		return "dns_provider_conflict"
	case errors.Is(err, ErrZoneValidation):
		return "dns_provider_validation"
	case errors.Is(err, ErrZoneUnsupported):
		return "dns_provider_unsupported"
	case errors.Is(err, ErrZoneUnavailable):
		return "dns_provider_unavailable"
	case errors.Is(err, authz.ErrForbidden):
		return "forbidden"
	case errors.Is(err, authz.ErrNotFound), errors.Is(err, ErrServerNotFound):
		return "not_found"
	case errors.Is(err, authz.ErrAuthorizationStore):
		return "authorization_unavailable"
	case errors.Is(err, ErrZoneDependency):
		return "service_unavailable"
	default:
		return "dns_provider_failed"
	}
}

func actionResourceType(action audit.Action) string {
	switch action {
	case audit.ActionDNSSECUpdate:
		return "dnssec"
	case audit.ActionRRsetReplace, audit.ActionRRsetDelete:
		return "rrset"
	case audit.ActionRecordCreate, audit.ActionRecordUpdate, audit.ActionRecordDelete:
		return "record"
	default:
		return "zone"
	}
}

func (s *Service) operationContext(ctx context.Context) (context.Context, func()) {
	return context.WithTimeout(ctx, s.actionTimeout)
}

type ZoneCreateInput = connector.ZoneCreateInput

type ZoneUpdateInput struct {
	Kind string
}

func (s *Service) ListZones(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, input connector.PageInput) (server.ZonePage, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return server.ZonePage{}, ErrZoneInput
	}
	zones, err := s.servers.ListZones(ctx, actor, environmentID, serverID, input)
	if errors.Is(err, server.ErrServerInput) {
		return server.ZonePage{}, ErrZoneInput
	}
	if err != nil {
		return server.ZonePage{}, mapZoneReadError(err)
	}
	return zones, nil
}

func (s *Service) GetZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, allowCached bool) (EditableZone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return EditableZone{}, ErrZoneInput
	}
	zone, err := s.servers.GetZone(ctx, actor, environmentID, serverID, zoneID, allowCached)
	if err != nil {
		return EditableZone{}, mapZoneReadError(err)
	}
	return s.editable(zone)
}

func (s *Service) GetZoneMetadata(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return Zone{}, ErrZoneInput
	}
	zone, err := s.servers.GetZoneMetadata(ctx, actor, environmentID, serverID, zoneID)
	if err != nil {
		return Zone{}, mapZoneReadError(err)
	}
	return zone, nil
}

func (s *Service) GetDNSSEC(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (DNSSEC, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return DNSSEC{}, ErrZoneInput
	}
	operationCtx, cancel := s.operationContext(ctx)
	defer cancel()
	status, err := s.servers.GetDNSSEC(operationCtx, actor, environmentID, serverID, zoneID)
	if err != nil {
		return DNSSEC{}, mapZoneReadError(err)
	}
	return status, nil
}

func (s *Service) UpdateDNSSEC(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, enabled bool) (DNSSEC, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return DNSSEC{}, ErrZoneInput
	}
	op := s.mutation(ctx, actor, environmentID, serverID, audit.ActionDNSSECUpdate, zoneID, zoneID, "", "", map[string]string{"enabled": fmt.Sprint(enabled), "zone_id": zoneID})
	return runMutation(ctx, op, func(ctx context.Context) (DNSSEC, error) { return op.updateDNSSEC(ctx, enabled) })
}

func (s *execution) updateDNSSEC(ctx context.Context, enabled bool) (DNSSEC, error) {
	zoneID := s.intent.ZoneID
	mutator, err := s.zoneAdministrationClient(ctx)
	if err != nil {
		return DNSSEC{}, err
	}
	if err := s.guard(ctx); err != nil {
		return DNSSEC{}, err
	}
	if err := mutator.SetDNSSEC(ctx, zoneID, enabled); err != nil {
		return DNSSEC{}, mapMutationError(err)
	}
	status, err := mutator.GetDNSSEC(ctx, zoneID)
	if err != nil {
		mapped := errors.Join(ErrZoneMutationUncertain, mapReaderError(err))
		return DNSSEC{}, mapped
	}
	if status.Enabled != enabled {
		return DNSSEC{}, ErrZoneMutationUncertain
	}
	s.completion = audit.Completion{Details: map[string]string{"enabled": fmt.Sprint(status.Enabled), "zone_id": zoneID}}
	return status, nil
}

func (s *Service) CreateZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, input ZoneCreateInput) (Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return Zone{}, ErrZoneInput
	}
	name, err := canonicalZoneName(input.Name)
	if err != nil {
		return Zone{}, err
	}
	if !validZoneKind(input.Kind) {
		return Zone{}, ErrZoneInput
	}
	input.Name = name
	op := s.mutation(ctx, actor, environmentID, serverID, audit.ActionZoneCreate, input.Name, "", "", "", map[string]string{"zone_name": input.Name, "zone_kind": input.Kind})
	return runMutation(ctx, op, func(ctx context.Context) (Zone, error) { return op.createZone(ctx, input) })
}

func (s *execution) createZone(ctx context.Context, input ZoneCreateInput) (Zone, error) {
	lifecycle, err := s.startZoneLifecycle(ctx)
	if err != nil {
		return Zone{}, err
	}
	if err := s.guard(ctx); err != nil {
		return Zone{}, err
	}
	zone, err := lifecycle.Client.CreateZone(ctx, input)
	if err != nil {
		return Zone{}, mapMutationError(err)
	}
	s.completion = audit.Completion{ZoneID: zone.ID, Details: map[string]string{"zone_name": zone.Name, "zone_kind": zone.Kind, "zone_id": zone.ID}}
	return Zone{Zone: zone}, nil
}

func (s *Service) UpdateZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, input ZoneUpdateInput) (Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return Zone{}, ErrZoneInput
	}
	if !validZoneKind(input.Kind) {
		return Zone{}, ErrZoneInput
	}
	details := map[string]string{"zone_id": zoneID}
	op := s.mutation(ctx, actor, environmentID, serverID, audit.ActionZoneUpdate, zoneID, zoneID, "", "", details)
	return runMutation(ctx, op, func(ctx context.Context) (Zone, error) {
		return op.updateZone(ctx, connector.ZoneUpdateInput{Kind: input.Kind})
	})
}

func (s *execution) updateZone(ctx context.Context, updateInput connector.ZoneUpdateInput) (Zone, error) {
	zoneID := s.intent.ZoneID
	details := map[string]string{"zone_id": zoneID}
	mutator, err := s.zoneAdministrationClient(ctx)
	if err != nil {
		return Zone{}, err
	}
	if err := s.guard(ctx); err != nil {
		return Zone{}, err
	}
	s.completion.Details = details
	update, err := mutator.UpdateZone(ctx, zoneID, updateInput)
	if update.Previous != nil {
		details["zone_name"], details["zone_kind"] = update.Previous.Name, update.Previous.Kind
	}
	if err != nil {
		mapped := mapReaderError(err)
		if update.Attempted {
			mapped = mapMutationError(err)
		}
		return Zone{}, mapped
	}
	zone, err := mutator.GetZone(ctx, zoneID)
	if err != nil {
		mapped := mapReaderError(err)
		if update.Attempted {
			mapped = errors.Join(ErrZoneMutationUncertain, mapped)
		}
		return Zone{}, mapped
	}
	details["zone_name"], details["zone_kind"] = zone.Name, zone.Kind
	if !update.Attempted && zone.Kind != updateInput.Kind {
		return Zone{}, ErrZoneConflict
	}
	details["zone_id"] = zone.ID
	return Zone{Zone: zone}, nil
}

func (s *execution) startZoneLifecycle(ctx context.Context) (server.ZoneLifecycle, error) {
	intent := s.intent
	lifecycle, err := s.servers.PrepareZoneLifecycle(ctx, intent.Actor, *intent.EnvironmentID, *intent.ServerID, intent.Action == audit.ActionZoneDelete)
	if err != nil {
		return server.ZoneLifecycle{}, mapServerError(err)
	}
	if lifecycle.Client == nil {
		return server.ZoneLifecycle{}, ErrZoneDependency
	}
	return lifecycle, nil
}

func (s *execution) zoneMutationClient(ctx context.Context) (connector.ZoneMutator, error) {
	mutator, err := s.servers.ClientForZoneMutation(ctx, s.intent.Actor, *s.intent.EnvironmentID, *s.intent.ServerID, s.intent.ZoneID)
	return mutator, mapServerError(err)
}

func (s *execution) zoneAdministrationClient(ctx context.Context) (connector.ZoneMutator, error) {
	mutator, err := s.servers.ClientForZoneAdministration(ctx, s.intent.Actor, *s.intent.EnvironmentID, *s.intent.ServerID, s.intent.ZoneID)
	return mutator, mapServerError(err)
}

func canonicalZoneName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n/\\?#") {
		return "", ErrZoneInput
	}
	if !strings.HasSuffix(value, ".") {
		value += "."
	}
	if utf8.RuneCountInString(value) > 255 || value == "." {
		return "", ErrZoneInput
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if label == "" || utf8.RuneCountInString(label) > 63 || strings.TrimSpace(label) != label {
			return "", ErrZoneInput
		}
	}
	return value, nil
}

func validZoneKind(value string) bool {
	return value != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= 100 &&
		strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n")
}

func mapServerError(err error) error {
	switch {
	case errors.Is(err, authz.ErrNotFound), errors.Is(err, server.ErrServerNotFound):
		return ErrServerNotFound
	case errors.Is(err, authz.ErrAuthorizationStore):
		return errors.Join(ErrZoneDependency, err)
	case errors.Is(err, server.ErrServerCredential), errors.Is(err, db.ErrQuery):
		return ErrZoneDependency
	default:
		return err
	}
}

func unavailableZoneMutation(metadata connector.ZoneMetadata) error {
	if metadata.MutationCapabilitiesUnavailable {
		return ErrZoneUnavailable
	}
	return ErrZoneUnsupported
}

func mapMutationError(err error) error {
	var deferred *providerlimit.Deferred
	var attempt interface{ MutationAttempted() bool }
	if errors.As(err, &deferred) {
		return deferred
	}
	switch {
	case errors.Is(err, connector.ErrConflict):
		return preserveConnectorError(ErrZoneConflict, err)
	case errors.Is(err, connector.ErrNotFound):
		return preserveConnectorError(ErrZoneNotFound, err)
	case errors.Is(err, connector.ErrUnsupported):
		return preserveConnectorError(ErrZoneUnsupported, err)
	case errors.Is(err, connector.ErrValidation):
		return preserveConnectorError(ErrZoneValidation, err)
	case errors.Is(err, connector.ErrAuthentication):
		return preserveConnectorError(ErrZoneAuthentication, err)
	case errors.As(err, &attempt) && !attempt.MutationAttempted():
		return ErrNotDispatched
	case errors.Is(err, connector.ErrMalformed), errors.Is(err, connector.ErrResponseTooLarge):
		return preserveConnectorError(errors.Join(ErrZoneMutationUncertain, ErrZoneMalformed), err)
	case errors.Is(err, connector.ErrTimeout):
		return preserveConnectorError(errors.Join(ErrZoneMutationUncertain, ErrZoneTimeout), err)
	case errors.Is(err, connector.ErrUnavailable), errors.Is(err, connector.ErrTLS), errors.Is(err, connector.ErrRedirect):
		return preserveConnectorError(errors.Join(ErrZoneMutationUncertain, ErrZoneUnavailable), err)
	default:
		return errors.Join(ErrZoneMutationUncertain, ErrZoneDependency)
	}
}

type preservedConnectorError struct {
	kind  error
	cause error
}

func (e *preservedConnectorError) Error() string { return e.kind.Error() }

func (e *preservedConnectorError) Unwrap() error { return errors.Join(e.kind, e.cause) }

func preserveConnectorError(kind, cause error) error {
	var upstream *connector.Error
	if !errors.As(cause, &upstream) {
		return kind
	}
	return &preservedConnectorError{kind: kind, cause: cause}
}

// ErrorDetail returns the upstream DNS rejection reason preserved by the service.
func ErrorDetail(err error) string {
	return connector.ErrorDetail(err)
}

func mapZoneReadError(err error) error {
	if mapped := mapReaderError(err); !errors.Is(mapped, ErrZoneDependency) {
		return mapped
	}
	return mapServerError(err)
}

func mapReaderError(err error) error {
	var deferred *providerlimit.Deferred
	if errors.As(err, &deferred) {
		return deferred
	}
	switch {
	case errors.Is(err, connector.ErrNotFound):
		return ErrZoneNotFound
	case errors.Is(err, connector.ErrUnsupported):
		return preserveConnectorError(ErrZoneUnsupported, err)
	case errors.Is(err, connector.ErrMalformed), errors.Is(err, connector.ErrResponseTooLarge):
		return ErrZoneMalformed
	case errors.Is(err, connector.ErrValidation):
		return preserveConnectorError(ErrZoneValidation, err)
	case errors.Is(err, connector.ErrAuthentication):
		return ErrZoneAuthentication
	case errors.Is(err, connector.ErrTimeout):
		return ErrZoneTimeout
	case errors.Is(err, connector.ErrUnavailable), errors.Is(err, connector.ErrTLS), errors.Is(err, connector.ErrRedirect):
		return ErrZoneUnavailable
	default:
		return ErrZoneDependency
	}
}
