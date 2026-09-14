// Package dns contains the application service for live authoritative DNS
// reads. It deliberately has no persistence of zone or RRset state.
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
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/pdns"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/izenadns/izena/internal/server"
)

var (
	ErrZoneInput             = errors.New("invalid zone input")
	ErrServerNotFound        = errors.New("PowerDNS server not found")
	ErrZoneNotFound          = errors.New("PowerDNS zone not found")
	ErrZoneConflict          = errors.New("PowerDNS zone conflicts with existing state")
	ErrZoneUnsupported       = errors.New("PowerDNS zone is unsupported")
	ErrSecondaryConversion   = errors.New("secondary conversion requires transfer primaries")
	ErrZoneMalformed         = errors.New("PowerDNS zone response was malformed")
	ErrZoneValidation        = errors.New("PowerDNS rejected the zone request")
	ErrZoneAuthentication    = errors.New("PowerDNS authentication failed")
	ErrZoneTimeout           = errors.New("PowerDNS zone request timed out")
	ErrZoneUnavailable       = errors.New("PowerDNS zone service unavailable")
	ErrZoneDependency        = errors.New("PowerDNS zone dependency unavailable")
	ErrZoneMutationUncertain = errors.New("PowerDNS zone mutation outcome is uncertain")
)

type Zone struct {
	ID     string
	Name   string
	Kind   string
	Serial *int64
	RRsets []RRset
	DNSSEC *bool
	Role   authz.Relation
}

// DNSSEC is the stable, high-level DNSSEC projection exposed by the API. It
// contains public key metadata only; private key material and low-level
// cryptokey operations remain behind the PowerDNS adapter.
type DNSSEC struct {
	Enabled bool
	Active  *bool
	Keys    []pdns.DNSSECKey
}

type RRset struct {
	Name     string
	Type     string
	TTL      int64
	Records  []Record
	Comments []Comment
}

type Record struct {
	Content  string
	Disabled bool
}

type Comment struct {
	Content    string
	Account    string
	ModifiedAt time.Time
}

type serverClientProvider interface {
	ClientForMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID) (pdns.ZoneMutator, error)
	ZoneRegistrations(context.Context, uuid.UUID, uuid.UUID) ([]authz.ServerRegistration, error)
	GetDNSSEC(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (pdns.DNSSEC, error)
	ClientForZoneMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (pdns.ZoneMutator, error)
	ClientForZoneAdministration(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (pdns.ZoneMutator, error)
	ListZones(context.Context, authz.Principal, uuid.UUID, uuid.UUID) ([]server.Zone, error)
	GetZone(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (server.Zone, error)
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
	// ActionTimeout bounds every synchronous multi-request PowerDNS operation,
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
		if diagnostic := pdns.ErrorDetail(err); diagnostic != "" {
			completion.Details["error_detail"] = diagnostic
		}
		if statusCode := pdns.ErrorStatusCode(err); statusCode > 0 {
			completion.Details["upstream_status"] = strconv.Itoa(statusCode)
		}
	}
	finalizeCtx, cancel := requestcontext.Cleanup(ctx, 2*time.Second)
	defer cancel()
	if finalizeErr := s.audit.Finalize(finalizeCtx, handle, status, code, completion); finalizeErr != nil {
		audit.NoteFinalizationFailure()
		// Keep the original PowerDNS result authoritative while making the
		// incomplete audit state visible to operators without dependency text.
		slog.Default().Error("audit finalization failed", "request_id", handle.RequestID, "event_id", handle.ID.String())
	}
}

func auditErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrSecondaryConversion):
		return "secondary_conversion_unsupported"
	case errors.Is(err, ErrZoneMutationUncertain):
		return "powerdns_outcome_unknown"
	case errors.Is(err, ErrZoneTimeout):
		return "powerdns_timeout"
	case errors.Is(err, ErrZoneAuthentication):
		return "powerdns_authentication"
	case errors.Is(err, ErrZoneNotFound):
		return "powerdns_not_found"
	case errors.Is(err, ErrZoneConflict):
		return "powerdns_conflict"
	case errors.Is(err, ErrZoneValidation):
		return "powerdns_validation"
	case errors.Is(err, ErrZoneUnsupported):
		return "powerdns_unsupported"
	case errors.Is(err, ErrZoneUnavailable):
		return "powerdns_unavailable"
	case errors.Is(err, authz.ErrForbidden):
		return "forbidden"
	case errors.Is(err, authz.ErrNotFound), errors.Is(err, ErrServerNotFound):
		return "not_found"
	case errors.Is(err, authz.ErrAuthorizationUnavailable):
		return "authorization_unavailable"
	case errors.Is(err, ErrZoneDependency):
		return "service_unavailable"
	default:
		return "powerdns_failed"
	}
}

func actionResourceType(action audit.Action) string {
	switch action {
	case audit.ActionDNSSECUpdate:
		return "dnssec"
	case audit.ActionRRsetReplace, audit.ActionRRsetDelete:
		return "rrset"
	default:
		return "zone"
	}
}

func (s *Service) operationContext(ctx context.Context) (context.Context, func()) {
	return context.WithTimeout(ctx, s.actionTimeout)
}

type ZoneCreateInput struct {
	Name        string
	Kind        string
	Nameservers *[]string
}

type ZoneUpdateInput struct {
	Kind string
}

func (s *Service) ListZones(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) ([]Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return nil, ErrZoneInput
	}
	zones, err := s.servers.ListZones(ctx, actor, environmentID, serverID)
	if err != nil {
		return nil, mapZoneReadError(err)
	}
	result := make([]Zone, 0, len(zones))
	for _, zone := range zones {
		value := mapZone(zone.Zone)
		value.Role = zone.Role
		result = append(result, value)
	}
	return result, nil
}

func (s *Service) GetZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !validZoneID(zoneID) {
		return Zone{}, ErrZoneInput
	}
	zone, err := s.servers.GetZone(ctx, actor, environmentID, serverID, zoneID)
	if err != nil {
		return Zone{}, mapZoneReadError(err)
	}
	value := mapZone(zone.Zone)
	value.Role = zone.Role
	return value, nil
}

func (s *Service) GetDNSSEC(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (DNSSEC, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !validZoneID(zoneID) {
		return DNSSEC{}, ErrZoneInput
	}
	operationCtx, cancel := s.operationContext(ctx)
	defer cancel()
	status, err := s.servers.GetDNSSEC(operationCtx, actor, environmentID, serverID, zoneID)
	if err != nil {
		return DNSSEC{}, mapZoneReadError(err)
	}
	return DNSSEC{Enabled: status.Enabled, Active: status.Active, Keys: status.Keys}, nil
}

func (s *Service) UpdateDNSSEC(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, enabled bool) (DNSSEC, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !validZoneID(zoneID) {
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
		return DNSSEC{Enabled: status.Enabled, Active: status.Active, Keys: status.Keys}, nil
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
	kind := normalizePublicKind(input.Kind)
	if kind == "" {
		return Zone{}, ErrZoneInput
	}
	createInput := pdns.ZoneCreateInput{Name: name, Kind: kind}
	if input.Nameservers != nil {
		values, normalizeErr := normalizeNameservers(*input.Nameservers, kind == "secondary")
		if normalizeErr != nil {
			return Zone{}, normalizeErr
		}
		if kind == "secondary" && len(values) == 0 {
			return Zone{}, ErrZoneInput
		}
		if kind == "secondary" {
			createInput.Masters = values
		} else {
			createInput.Nameservers = values
		}
	} else if kind == "secondary" {
		return Zone{}, ErrZoneInput
	}
	return runMutation(ctx, s, func(ctx context.Context) (Zone, error) {
		return s.createZoneLocked(ctx, actor, environmentID, serverID, createInput)
	})
}

func (s *Service) createZoneLocked(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, input pdns.ZoneCreateInput) (Zone, error) {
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
	if environmentID == uuid.Nil || serverID == uuid.Nil || !validZoneID(zoneID) {
		return Zone{}, ErrZoneInput
	}
	kind := normalizePublicKind(input.Kind)
	if kind == "" {
		return Zone{}, ErrZoneInput
	}
	updateInput := pdns.ZoneUpdateInput{Kind: kind}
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
		if updateInput.Kind == "secondary" {
			current, err := mutator.GetZoneMetadata(ctx, zoneID)
			if err != nil {
				mapped := mapReaderError(err)
				s.finishAudit(ctx, auditHandle, mapped, audit.Completion{})
				return Zone{}, mapped
			}
			details["zone_name"], details["zone_kind"] = current.Name, current.Kind
			if current.Kind != "secondary" {
				mapped := errors.Join(ErrZoneUnsupported, ErrSecondaryConversion)
				s.finishAudit(ctx, auditHandle, mapped, audit.Completion{Details: details})
				return Zone{}, mapped
			}
			// A kind-only API cannot supply transfer primaries. An existing
			// secondary is a read-only no-op, never a reapplication of its kind.
		} else {
			if err := mutator.UpdateZone(ctx, zoneID, updateInput); err != nil {
				mapped := mapMutationError(err)
				s.finishAudit(ctx, auditHandle, mapped, audit.Completion{})
				return Zone{}, mapped
			}
		}
		zone, err := mutator.GetZone(ctx, zoneID)
		if err != nil {
			mapped := mapReaderError(err)
			if updateInput.Kind != "secondary" {
				mapped = errors.Join(ErrZoneMutationUncertain, mapped)
			}
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{Details: details})
			return Zone{}, mapped
		}
		details["zone_name"], details["zone_kind"] = zone.Name, zone.Kind
		if updateInput.Kind == "secondary" && zone.Kind != "secondary" {
			mapped := errors.Join(ErrZoneUnsupported, ErrSecondaryConversion)
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{Details: details})
			return Zone{}, mapped
		}
		details["zone_id"] = zone.ID
		s.finishAudit(ctx, auditHandle, nil, audit.Completion{Details: details})
		return mapZone(zone), nil
	})
}

func validZoneID(value string) bool {
	return utf8.ValidString(value) && strings.TrimSpace(value) != "" && utf8.RuneCountInString(value) <= 255 && !strings.ContainsAny(value, "/\\?#\r\n\x00")
}

func (s *Service) mutationClient(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) (pdns.ZoneMutator, error) {
	mutator, err := s.servers.ClientForMutation(ctx, actor, environmentID, serverID)
	if err != nil {
		return nil, mapServerError(err)
	}
	if mutator == nil {
		return nil, ErrZoneDependency
	}
	return mutator, nil
}

func (s *Service) zoneMutationClient(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (pdns.ZoneMutator, error) {
	mutator, err := s.servers.ClientForZoneMutation(ctx, actor, environmentID, serverID, zoneID)
	return mutator, mapServerError(err)
}

func (s *Service) zoneAdministrationClient(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (pdns.ZoneMutator, error) {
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

func normalizeNameservers(values []string, masters bool) ([]string, error) {
	if len(values) > 32 {
		return nil, ErrZoneInput
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if masters {
			value = strings.TrimSpace(value)
			if value == "" || len(value) > 255 || strings.ContainsAny(value, " \t\x00\r\n/\\?#") {
				return nil, ErrZoneInput
			}
			result = append(result, value)
			continue
		}
		name, err := canonicalZoneName(value)
		if err != nil {
			return nil, err
		}
		result = append(result, name)
	}
	return result, nil
}

func normalizePublicKind(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "native", "primary", "secondary":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return ""
	}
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

func mapMutationError(err error) error {
	switch {
	case errors.Is(err, pdns.ErrConflict):
		return preservePDNSError(ErrZoneConflict, err)
	case errors.Is(err, pdns.ErrNotFound):
		return preservePDNSError(ErrZoneNotFound, err)
	case errors.Is(err, pdns.ErrUnsupported):
		return preservePDNSError(ErrZoneUnsupported, err)
	case errors.Is(err, pdns.ErrValidation):
		return preservePDNSError(ErrZoneValidation, err)
	case errors.Is(err, pdns.ErrMalformed), errors.Is(err, pdns.ErrResponseTooLarge):
		return preservePDNSError(errors.Join(ErrZoneMutationUncertain, ErrZoneMalformed), err)
	case errors.Is(err, pdns.ErrAuthentication):
		return preservePDNSError(ErrZoneAuthentication, err)
	case errors.Is(err, pdns.ErrTimeout):
		return preservePDNSError(errors.Join(ErrZoneMutationUncertain, ErrZoneTimeout), err)
	case errors.Is(err, pdns.ErrUnavailable), errors.Is(err, pdns.ErrTLS), errors.Is(err, pdns.ErrRedirect):
		return preservePDNSError(errors.Join(ErrZoneMutationUncertain, ErrZoneUnavailable), err)
	default:
		return ErrZoneDependency
	}
}

type preservedPDNSError struct {
	kind  error
	cause error
}

func (e *preservedPDNSError) Error() string { return e.kind.Error() }

func (e *preservedPDNSError) Unwrap() error { return errors.Join(e.kind, e.cause) }

func preservePDNSError(kind, cause error) error {
	var upstream *pdns.Error
	if !errors.As(cause, &upstream) {
		return kind
	}
	return &preservedPDNSError{kind: kind, cause: cause}
}

// ErrorDetail returns the PowerDNS rejection reason preserved by the service.
func ErrorDetail(err error) string {
	return pdns.ErrorDetail(err)
}

func mapZoneReadError(err error) error {
	var upstream *pdns.Error
	if errors.As(err, &upstream) {
		return mapReaderError(err)
	}
	return mapServerError(err)
}

func mapReaderError(err error) error {
	switch {
	case errors.Is(err, pdns.ErrNotFound):
		return ErrZoneNotFound
	case errors.Is(err, pdns.ErrUnsupported):
		return preservePDNSError(ErrZoneUnsupported, err)
	case errors.Is(err, pdns.ErrMalformed), errors.Is(err, pdns.ErrResponseTooLarge):
		return ErrZoneMalformed
	case errors.Is(err, pdns.ErrValidation):
		return preservePDNSError(ErrZoneValidation, err)
	case errors.Is(err, pdns.ErrAuthentication):
		return ErrZoneAuthentication
	case errors.Is(err, pdns.ErrTimeout):
		return ErrZoneTimeout
	case errors.Is(err, pdns.ErrUnavailable), errors.Is(err, pdns.ErrTLS), errors.Is(err, pdns.ErrRedirect):
		return ErrZoneUnavailable
	default:
		return ErrZoneDependency
	}
}

func mapZone(zone pdns.Zone) Zone {
	rrsets := make([]RRset, 0, len(zone.RRsets))
	for _, rrset := range zone.RRsets {
		rrsets = append(rrsets, mapRRset(rrset))
	}
	return Zone{ID: zone.ID, Name: zone.Name, Kind: zone.Kind, Serial: zone.Serial, RRsets: rrsets, DNSSEC: zone.DNSSEC}
}
