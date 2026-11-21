// Package dns contains the application service for live authoritative DNS
// reads. It deliberately has no persistence of zone or record state.
package dns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/izenadns/izena/internal/server"
)

var (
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

type Zone struct {
	DNSSECUnavailable         bool
	DNSSECDetails             *connector.DNSSEC
	PublishedRRsets           []connector.PublishedRRset
	Records                   []connector.IndividualRecord
	RecordInventoryIncomplete bool
	ID                        string
	Name                      string
	Kind                      string
	Serial                    *int64
	RRsets                    []RRset
	DNSSEC                    *bool
	Role                      authz.Relation
	Capabilities              *connector.ZoneCapabilities
}

// DNSSEC is the stable, high-level DNSSEC projection exposed by the API. It
// contains public key metadata only; private key material and low-level
// cryptokey operations remain behind the upstream DNS adapter.
type DNSSEC = connector.DNSSEC

type RRset struct {
	AutomaticTTL bool
	Name         string
	Type         string
	TTL          int64
	Records      []Record
	Comments     []Comment
}

type Record = connector.Record

type Comment struct {
	Content    string
	Account    string
	ModifiedAt time.Time
}

type serverClientProvider interface {
	ClientForMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID) (connector.ZoneMutator, error)
	ZoneRegistrations(context.Context, uuid.UUID, uuid.UUID) ([]authz.ServerRegistration, error)
	GetDNSSEC(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.DNSSEC, error)
	GetZoneSettings(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneSettings, error)
	ClientForZoneMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneMutator, error)
	ClientForZoneAdministration(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneMutator, error)
	ListZones(context.Context, authz.Principal, uuid.UUID, uuid.UUID, connector.PageInput) (server.ZonePage, error)
	GetZone(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (server.Zone, error)
	GetZoneMetadata(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (server.Zone, error)
}

type ZoneGrantCleaner interface {
	DeleteZoneGrants(context.Context, string, ...authz.ServerRegistration) error
}

type Service struct {
	servers    serverClientProvider
	zoneGrants ZoneGrantCleaner
	locker     locking.Locker
	authorizer interface {
		Authorize(context.Context, authz.Principal, authz.Permission, authz.Resource) error
	}
	actionTimeout time.Duration
	audit         *audit.Writer
}

type Options struct {
	Authorizer interface {
		Authorize(context.Context, authz.Principal, authz.Permission, authz.Resource) error
	}
	// ActionTimeout bounds every synchronous multi-request upstream DNS operation,
	// including zone actions and DNSSEC mutation readback.
	ActionTimeout time.Duration
	// Audit records mutation intent and the authoritative result.
	Audit *audit.Writer
	// ZoneGrantCleaner suspends selected-zone authorization before deletion
	// and restores it if the upstream zone is retained.
	ZoneGrantCleaner ZoneGrantCleaner
	// Locker serializes zone creation/deletion and selected-zone grant changes
	// so recreation cannot race deletion failure recovery.
	Locker locking.Locker
}

const defaultActionTimeout = time.Minute

func NewService(servers serverClientProvider, opts Options) (*Service, error) {
	if servers == nil || opts.Authorizer == nil || opts.Audit == nil || opts.Locker == nil || opts.ZoneGrantCleaner == nil {
		return nil, ErrZoneDependency
	}
	if opts.ActionTimeout <= 0 {
		opts.ActionTimeout = defaultActionTimeout
	}
	return &Service{servers: servers, zoneGrants: opts.ZoneGrantCleaner, locker: opts.Locker, authorizer: opts.Authorizer, actionTimeout: opts.ActionTimeout, audit: opts.Audit}, nil
}

func (s *Service) startAudit(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, action audit.Action, resourceID, zoneID, rrsetName, rrsetType string, details map[string]string) (audit.Handle, error) {
	requestID := observability.RequestIDFromContext(ctx)
	if requestID == "" {
		requestID = uuid.NewString()
	}
	input := audit.Input{EnvironmentID: &environmentID, ServerID: &serverID, Actor: actor, Action: action, ResourceType: string(actionResourceType(action)), ResourceID: resourceID, ZoneID: zoneID, RRsetName: rrsetName, RRsetType: rrsetType, RequestID: requestID, Details: details}
	return s.audit.Start(ctx, input)
}

func (s *Service) finishAudit(ctx context.Context, handle audit.Handle, err error, completion audit.Completion) {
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
	finalizeCtx, cancel := requestcontext.Cleanup(ctx, 2*time.Second)
	defer cancel()
	if finalizeErr := s.audit.Finalize(finalizeCtx, handle, status, code, completion); finalizeErr != nil {
		audit.NoteFinalizationFailure()
		// Keep the original upstream DNS result authoritative while making the
		// incomplete audit state visible to operators without dependency text.
		slog.Default().Error("audit finalization failed", "request_id", handle.RequestID, "event_id", handle.ID.String())
	}
}

func auditErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrZoneMutationUncertain):
		return "dns_provider_outcome_unknown"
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
	case errors.Is(err, authz.ErrAuthorizationUnavailable):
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

func (s *Service) GetZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return Zone{}, ErrZoneInput
	}
	zone, err := s.servers.GetZone(ctx, actor, environmentID, serverID, zoneID)
	if err != nil {
		return Zone{}, mapZoneReadError(err)
	}
	value := mapZone(zone.Zone)
	value.Role = zone.Role
	value.Records = zone.Records
	return value, nil
}

func (s *Service) GetZoneMetadata(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return Zone{}, ErrZoneInput
	}
	zone, err := s.servers.GetZoneMetadata(ctx, actor, environmentID, serverID, zoneID)
	if err != nil {
		return Zone{}, mapZoneReadError(err)
	}
	result := mapZone(zone.Zone)
	result.Role = zone.Role
	return result, nil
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
	return runMutation(ctx, s, func(ctx context.Context) (DNSSEC, error) {
		auditHandle, err := s.startAudit(ctx, actor, environmentID, serverID, audit.ActionDNSSECUpdate, zoneID, zoneID, "", "", map[string]string{"enabled": fmt.Sprint(enabled), "zone_id": zoneID})
		if err != nil {
			return DNSSEC{}, err
		}
		mutator, err := s.zoneAdministrationClient(ctx, actor, environmentID, serverID, zoneID)
		if err != nil {
			s.finishAudit(ctx, auditHandle, err, audit.Completion{})
			return DNSSEC{}, err
		}
		if err := mutator.SetDNSSEC(ctx, zoneID, enabled); err != nil {
			mapped := mapMutationError(err)
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{})
			return DNSSEC{}, mapped
		}
		status, err := mutator.GetDNSSEC(ctx, zoneID)
		if err != nil {
			mapped := errors.Join(ErrZoneMutationUncertain, mapReaderError(err))
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{})
			return DNSSEC{}, mapped
		}
		if status.Enabled != enabled {
			s.finishAudit(ctx, auditHandle, ErrZoneMutationUncertain, audit.Completion{})
			return DNSSEC{}, ErrZoneMutationUncertain
		}
		s.finishAudit(ctx, auditHandle, nil, audit.Completion{Details: map[string]string{"enabled": fmt.Sprint(status.Enabled), "zone_id": zoneID}})
		return status, nil
	})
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
	return runMutation(ctx, s, func(ctx context.Context) (Zone, error) {
		return s.createZoneLocked(ctx, actor, environmentID, serverID, input)
	})
}

func (s *Service) createZoneLocked(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, input connector.ZoneCreateInput) (Zone, error) {
	if err := s.authorizeEnvironmentOwner(ctx, actor, environmentID); err != nil {
		return Zone{}, err
	}
	auditHandle, err := s.startAudit(ctx, actor, environmentID, serverID, audit.ActionZoneCreate, input.Name, "", "", "", map[string]string{"zone_name": input.Name, "zone_kind": input.Kind})
	if err != nil {
		return Zone{}, err
	}
	mutator, err := s.mutationClient(ctx, actor, environmentID, serverID)
	if err != nil {
		s.finishAudit(ctx, auditHandle, err, audit.Completion{})
		return Zone{}, err
	}
	zone, err := mutator.CreateZone(ctx, input)
	if err != nil {
		mapped := mapMutationError(err)
		s.finishAudit(ctx, auditHandle, mapped, audit.Completion{})
		return Zone{}, mapped
	}
	s.finishAudit(ctx, auditHandle, nil, audit.Completion{ZoneID: zone.ID, Details: map[string]string{"zone_name": zone.Name, "zone_kind": zone.Kind, "zone_id": zone.ID}})
	return mapZone(zone), nil
}

func (s *Service) UpdateZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, input ZoneUpdateInput) (Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return Zone{}, ErrZoneInput
	}
	if !validZoneKind(input.Kind) {
		return Zone{}, ErrZoneInput
	}
	updateInput := connector.ZoneUpdateInput{Kind: input.Kind}
	return runMutation(ctx, s, func(ctx context.Context) (Zone, error) {
		details := map[string]string{"zone_id": zoneID}
		auditHandle, err := s.startAudit(ctx, actor, environmentID, serverID, audit.ActionZoneUpdate, zoneID, zoneID, "", "", details)
		if err != nil {
			return Zone{}, err
		}
		mutator, err := s.zoneAdministrationClient(ctx, actor, environmentID, serverID, zoneID)
		if err != nil {
			s.finishAudit(ctx, auditHandle, err, audit.Completion{})
			return Zone{}, err
		}
		update, err := mutator.UpdateZone(ctx, zoneID, updateInput)
		if update.Previous != nil {
			details["zone_name"], details["zone_kind"] = update.Previous.Name, update.Previous.Kind
		}
		if err != nil {
			mapped := mapReaderError(err)
			if update.Attempted {
				mapped = mapMutationError(err)
			}
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{Details: details})
			return Zone{}, mapped
		}
		zone, err := mutator.GetZone(ctx, zoneID)
		if err != nil {
			mapped := mapReaderError(err)
			if update.Attempted {
				mapped = errors.Join(ErrZoneMutationUncertain, mapped)
			}
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{Details: details})
			return Zone{}, mapped
		}
		details["zone_name"], details["zone_kind"] = zone.Name, zone.Kind
		if !update.Attempted && zone.Kind != updateInput.Kind {
			mapped := ErrZoneConflict
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{Details: details})
			return Zone{}, mapped
		}
		details["zone_id"] = zone.ID
		s.finishAudit(ctx, auditHandle, nil, audit.Completion{Details: details})
		return mapZone(zone), nil
	})
}

func (s *Service) mutationClient(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) (connector.ZoneMutator, error) {
	mutator, err := s.servers.ClientForMutation(ctx, actor, environmentID, serverID)
	if err != nil {
		return nil, mapServerError(err)
	}
	if mutator == nil {
		return nil, ErrZoneDependency
	}
	return mutator, nil
}

func (s *Service) zoneMutationClient(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneMutator, error) {
	mutator, err := s.servers.ClientForZoneMutation(ctx, actor, environmentID, serverID, zoneID)
	return mutator, mapServerError(err)
}

func (s *Service) zoneAdministrationClient(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneMutator, error) {
	mutator, err := s.servers.ClientForZoneAdministration(ctx, actor, environmentID, serverID, zoneID)
	return mutator, mapServerError(err)
}

func (s *Service) authorizeEnvironmentOwner(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) error {
	return s.authorizer.Authorize(ctx, actor, authz.PermissionDeleteEnvironment, authz.Environment(environmentID.String()))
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
	case errors.Is(err, authz.ErrAuthorizationUnavailable):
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
	switch {
	case errors.Is(err, connector.ErrConflict):
		return preserveConnectorError(ErrZoneConflict, err)
	case errors.Is(err, connector.ErrNotFound):
		return preserveConnectorError(ErrZoneNotFound, err)
	case errors.Is(err, connector.ErrUnsupported):
		return preserveConnectorError(ErrZoneUnsupported, err)
	case errors.Is(err, connector.ErrValidation):
		return preserveConnectorError(ErrZoneValidation, err)
	case errors.Is(err, connector.ErrMalformed), errors.Is(err, connector.ErrResponseTooLarge):
		return preserveConnectorError(errors.Join(ErrZoneMutationUncertain, ErrZoneMalformed), err)
	case errors.Is(err, connector.ErrAuthentication):
		return preserveConnectorError(ErrZoneAuthentication, err)
	case errors.Is(err, connector.ErrTimeout):
		return preserveConnectorError(errors.Join(ErrZoneMutationUncertain, ErrZoneTimeout), err)
	case errors.Is(err, connector.ErrUnavailable), errors.Is(err, connector.ErrTLS), errors.Is(err, connector.ErrRedirect):
		return preserveConnectorError(errors.Join(ErrZoneMutationUncertain, ErrZoneUnavailable), err)
	default:
		return ErrZoneDependency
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

func mapZone(zone connector.Zone) Zone {
	rrsets := make([]RRset, 0, len(zone.RRsets))
	for _, rrset := range zone.RRsets {
		rrsets = append(rrsets, mapRRset(rrset))
	}
	return Zone{ID: zone.ID, Name: zone.Name, Kind: zone.Kind, Serial: zone.Serial, RRsets: rrsets, DNSSEC: zone.DNSSEC, Capabilities: zone.Capabilities,
		DNSSECUnavailable: zone.DNSSECUnavailable, DNSSECDetails: zone.DNSSECDetails,
		PublishedRRsets:           zone.PublishedRRsets,
		RecordInventoryIncomplete: zone.RecordInventoryIncomplete}
}
