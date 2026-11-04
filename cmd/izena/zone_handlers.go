package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/dns"
)

func (h apiHandler) ListZones(ctx context.Context, request api.ListZonesRequestObject) (api.ListZonesResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	values, err := h.zones.ListZones(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId))
	if err != nil {
		return nil, listZonesError(err)
	}
	items := make([]api.Zone, 0, len(values))
	for _, value := range values {
		items = append(items, zoneResponse(value))
	}
	return api.ListZones200JSONResponse(items), nil
}

func (h apiHandler) CreateZone(ctx context.Context, request api.CreateZoneRequestObject) (api.CreateZoneResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_zone", "The zone request is invalid")
	}
	value, err := h.zones.CreateZone(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), dns.ZoneCreateInput{
		Name: request.Body.Name, Kind: string(request.Body.Kind), Nameservers: request.Body.Nameservers,
	})
	if err != nil {
		return nil, createZoneError(err)
	}
	return api.CreateZone201JSONResponse(zoneResponse(value)), nil
}

func (h apiHandler) GetZone(ctx context.Context, request api.GetZoneRequestObject) (api.GetZoneResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	value, err := h.zones.GetZone(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId)
	if err != nil {
		return nil, getZoneError(err)
	}
	return api.GetZone200JSONResponse(zoneResponse(value)), nil
}

func (h apiHandler) UpdateZone(ctx context.Context, request api.UpdateZoneRequestObject) (api.UpdateZoneResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_zone", "The zone request is invalid")
	}
	value, err := h.zones.UpdateZone(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, dns.ZoneUpdateInput{
		Kind: string(request.Body.Kind),
	})
	if err != nil {
		return nil, updateZoneError(err)
	}
	return api.UpdateZone200JSONResponse(zoneResponse(value)), nil
}

func (h apiHandler) DeleteZone(ctx context.Context, request api.DeleteZoneRequestObject) (api.DeleteZoneResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if err := h.zones.DeleteZone(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId); err != nil {
		return nil, deleteZoneError(err)
	}
	return api.DeleteZone204Response{}, nil
}

func zoneResponse(value dns.Zone) api.Zone {
	rrsets := make([]api.RRset, 0, len(value.RRsets))
	for _, rrset := range value.RRsets {
		rrsets = append(rrsets, rrsetResponse(rrset))
	}
	result := api.Zone{Id: value.ID, Name: value.Name, Kind: api.ZoneKind(value.Kind), Serial: value.Serial, Rrsets: rrsets, Dnssec: value.DNSSEC}
	if value.Role != "" {
		role := api.ZoneRole(value.Role)
		result.Role = &role
	}
	return result
}

func powerDNSRejectionDetail(err error, summary string) string {
	if diagnostic := dns.ErrorDetail(err); diagnostic != "" {
		return summary + " " + diagnostic
	}
	return summary
}

func listZonesError(err error) error {
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_zone", "The zone request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view zones")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, dns.ErrZoneUnsupported):
		return problemError(422, "unsupported_zone", powerDNSRejectionDetail(err, "The server returned an unsupported zone"))
	case errors.Is(err, dns.ErrZoneValidation):
		return problemError(422, "pdns_validation_failed", powerDNSRejectionDetail(err, "PowerDNS rejected the zone request"))
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "zone_upstream_failed", "The PowerDNS server could not provide zones")
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "zone_upstream_timeout", "The PowerDNS server timed out")
	default:
		return problemError(503, "zone_service_unavailable", "Zone service is temporarily unavailable")
	}
}

func getZoneError(err error) error {
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_zone", "The zone request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view zones")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, dns.ErrZoneNotFound):
		return problemError(404, "zone_not_found", "Zone not found")
	case errors.Is(err, dns.ErrZoneUnsupported):
		return problemError(422, "unsupported_zone", powerDNSRejectionDetail(err, "The server returned an unsupported zone"))
	case errors.Is(err, dns.ErrZoneValidation):
		return problemError(422, "pdns_validation_failed", powerDNSRejectionDetail(err, "PowerDNS rejected the zone request"))
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "zone_upstream_failed", "The PowerDNS server could not provide the zone")
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "zone_upstream_timeout", "The PowerDNS server timed out")
	default:
		return problemError(503, "zone_service_unavailable", "Zone service is temporarily unavailable")
	}
}

func createZoneError(err error) error {
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_zone", "The zone request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to create zones")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(422, "server_not_found", "Server not found")
	case errors.Is(err, dns.ErrZoneConflict):
		return problemError(409, "zone_exists", "A zone with that identity already exists")
	case errors.Is(err, dns.ErrZoneUnsupported), errors.Is(err, dns.ErrZoneValidation):
		return problemError(422, "invalid_zone", powerDNSRejectionDetail(err, "The zone request was rejected by PowerDNS"))
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "zone_upstream_timeout", "The PowerDNS server timed out")
	case errors.Is(err, dns.ErrZoneMutationUncertain):
		return problemError(502, "zone_upstream_failed", "The PowerDNS server could not confirm the zone creation")
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "zone_upstream_failed", "The PowerDNS server could not create the zone")
	default:
		return preserveSessionError(err, problemError(503, "zone_service_unavailable", "Zone service is temporarily unavailable"))
	}
}

func updateZoneError(err error) error {
	switch {
	case errors.Is(err, dns.ErrSecondaryConversion):
		return problemError(422, "secondary_conversion_unsupported", "Cannot convert to secondary with a kind-only update. Transfer primaries must be configured; create a secondary with primary addresses or configure the existing zone directly in PowerDNS.")
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_zone", "The zone request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to update zones")
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "zone_upstream_timeout", "The PowerDNS server timed out")
	case errors.Is(err, dns.ErrZoneMutationUncertain):
		return problemError(502, "zone_upstream_failed", "The PowerDNS server could not confirm the zone update")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, dns.ErrZoneNotFound):
		return problemError(404, "zone_not_found", "Zone not found")
	case errors.Is(err, dns.ErrZoneUnsupported), errors.Is(err, dns.ErrZoneValidation):
		return problemError(422, "invalid_zone", powerDNSRejectionDetail(err, "The zone update was rejected by PowerDNS"))
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "zone_upstream_failed", "The PowerDNS server could not update the zone")
	default:
		return problemError(503, "zone_service_unavailable", "Zone service is temporarily unavailable")
	}
}

func deleteZoneError(err error) error {
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_zone", "The zone request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to delete zones")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, dns.ErrZoneNotFound):
		return problemError(404, "zone_not_found", "Zone not found")
	case errors.Is(err, dns.ErrZoneValidation), errors.Is(err, dns.ErrZoneUnsupported):
		return problemError(422, "invalid_zone", powerDNSRejectionDetail(err, "The zone deletion was rejected by PowerDNS"))
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "zone_upstream_timeout", "The PowerDNS server timed out")
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable), errors.Is(err, dns.ErrZoneMutationUncertain):
		return problemError(502, "zone_upstream_failed", "The PowerDNS server could not delete the zone")
	default:
		return preserveSessionError(err, problemError(503, "zone_service_unavailable", "Zone service is temporarily unavailable"))
	}
}
