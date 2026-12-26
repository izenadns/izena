package main

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/server"
)

func (h apiHandler) ListZones(ctx context.Context, request api.ListZonesRequestObject) (api.ListZonesResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	var input connector.PageInput
	if request.Params.Limit != nil {
		input.Limit = *request.Params.Limit
		if input.Limit < 1 {
			return nil, listZonesError(dns.ErrZoneInput)
		}
	}
	if request.Params.Cursor != nil {
		input.Cursor = *request.Params.Cursor
		if input.Cursor == "" {
			return nil, listZonesError(dns.ErrZoneInput)
		}
	}
	page, err := h.zones.ListZones(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), input)
	if err != nil {
		return nil, listZonesError(err)
	}
	items := make([]api.Zone, 0, len(page.Items))
	for _, value := range page.Items {
		item := zoneResponse(value)

		item.ObservedCounts = zoneCountsResponse(value.ObservedCounts)
		items = append(items, item)
	}
	return api.ListZones200JSONResponse{Items: items, NextCursor: optionalStringPointer(page.NextCursor)}, nil
}

func (h apiHandler) CreateZone(ctx context.Context, request api.CreateZoneRequestObject) (api.CreateZoneResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_zone", "The zone request is invalid")
	}
	var settings map[string][]string
	if request.Body.Settings != nil {
		settings = *request.Body.Settings
	}
	value, err := h.zones.CreateZone(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), dns.ZoneCreateInput{
		Name: request.Body.Name, Kind: request.Body.Kind, Settings: settings,
	})
	if err != nil {
		return nil, createZoneError(err)
	}
	return api.CreateZone201JSONResponse(zoneResponse(value)), nil
}

func (h apiHandler) GetZone(ctx context.Context, request api.GetZoneRequestObject) (api.GetZoneResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	allowCached := request.Params.IzenaAllowCached != nil && *request.Params.IzenaAllowCached == api.True
	value, err := h.zones.GetZone(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, allowCached)
	if err != nil {
		return nil, getZoneError(err)
	}
	response := zoneResponse(value.Zone)
	response.ZoneContext = optionalStringPointer(value.ZoneContext)
	for i, v := range value.RRsetVersions {
		response.Rrsets[i].ResourceVersion = &v
	}
	for i, v := range value.RecordVersions {
		(*response.Records)[i].ResourceVersion = &v
	}
	return api.GetZone200JSONResponse(response), nil
}

func (h apiHandler) GetZoneMetadata(ctx context.Context, request api.GetZoneMetadataRequestObject) (api.GetZoneMetadataResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	zone, err := h.zones.GetZoneMetadata(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId)
	if err != nil {
		return nil, getZoneError(err)
	}
	result := api.GetZoneMetadata200JSONResponse{
		Id: zone.ID, Name: zone.Name, Kind: zone.Kind, Role: api.ZoneSummaryRole(zone.Role),
		Dnssec: zone.DNSSEC, Serial: zone.Serial,
	}
	if zone.DNSSECUnavailable {
		result.DnssecUnavailable = &zone.DNSSECUnavailable
	}
	return result, nil
}

func (h apiHandler) UpdateZone(ctx context.Context, request api.UpdateZoneRequestObject) (api.UpdateZoneResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_zone", "The zone request is invalid")
	}
	value, err := h.zones.UpdateZone(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, request.Params.IzenaExpectedVersion, dns.ZoneUpdateInput{
		Kind: request.Body.Kind,
	})
	if err != nil {
		return nil, updateZoneError(err)
	}
	return api.UpdateZone200JSONResponse(zoneResponse(value)), nil
}

func (h apiHandler) DeleteZone(ctx context.Context, request api.DeleteZoneRequestObject) (api.DeleteZoneResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	if err := h.zones.DeleteZone(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, request.Params.IzenaExpectedVersion); err != nil {
		failure := deleteZoneError(err)
		var problem *httpserver.ProblemError
		if errors.Is(err, dns.ErrZoneGrantsRemoved) && errors.As(failure, &problem) {
			problem.ZoneGrantsRemoved = true
			problem.Detail = strings.TrimSuffix(problem.Detail, ".") + ". Selected zone grants were removed."
		}
		return nil, failure
	}
	return api.DeleteZone204Response{}, nil
}

func zoneResponse(value dns.Zone) api.Zone {
	rrsets := make([]api.RRset, 0, len(value.RRsets))
	for _, rrset := range value.RRsets {
		rrsets = append(rrsets, rrsetResponse(rrset))
	}
	result := api.Zone{Id: value.ID, Name: value.Name, Kind: value.Kind, Serial: value.Serial, Rrsets: rrsets, Dnssec: value.DNSSEC, Capabilities: zoneCapabilitiesResponse(value.Capabilities)}
	if value.DNSSECUnavailable {
		result.DnssecUnavailable = &value.DNSSECUnavailable
	}
	if value.DNSSECDetails != nil {
		details := dnssecResponse(dns.DNSSEC(*value.DNSSECDetails))
		result.DnssecDetails = &details
	}
	if len(value.PublishedRRsets) > 0 {
		published := make([]api.PublishedRRset, 0, len(value.PublishedRRsets))
		for _, rrset := range value.PublishedRRsets {
			published = append(published, api.PublishedRRset{Name: rrset.Name, Type: rrset.Type, Ttl: rrset.TTL, Records: rrset.Records})
		}
		result.PublishedRrsets = &published
	}
	if value.RecordInventoryIncomplete {
		result.RecordInventoryIncomplete = &value.RecordInventoryIncomplete
	}
	result.RecordCount = value.RecordCount
	result.RrsetCount = value.RRsetCount
	if value.Records != nil {
		records := make([]api.DNSRecord, 0, len(value.Records))
		for _, record := range value.Records {
			records = append(records, dnsRecordResponse(record))
		}
		result.Records = &records
	}
	if value.Role != "" {
		role := api.ZoneRole(value.Role)
		result.Role = &role
	}
	return result
}

func providerRejectionDetail(err error, fallback string) string {
	if diagnostic := dns.ErrorDetail(err); diagnostic != "" {
		return diagnostic
	}
	return fallback
}

func listZonesError(err error) error {
	switch {
	case errors.Is(err, server.ErrServerChanged):
		return problemError(409, "zone_traversal_changed", "Restart the zone list from the first page")
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_zone", "The zone request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view zones")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, dns.ErrZoneUnsupported):
		return problemError(422, "unsupported_zone", providerRejectionDetail(err, "The server returned an unsupported zone"))
	case errors.Is(err, dns.ErrZoneValidation):
		return problemError(422, "zone_provider_validation_failed", providerRejectionDetail(err, "the DNS provider rejected the zone request"))
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "zone_upstream_failed", "The DNS provider could not provide zones")
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "zone_upstream_timeout", "The DNS provider timed out")
	default:
		return preserveSessionError(err, problemError(503, "zone_service_unavailable", "Zone service is temporarily unavailable"))
	}
}

func getZoneError(err error) error {
	switch {
	case errors.Is(err, dns.ErrZoneReadBusy):
		problem := problemError(503, "zone_read_busy", "The zone is being refreshed or updated. Try again later.")
		problem.RetryAfter = 1
		return problem
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_zone", "The zone request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view zones")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, dns.ErrZoneNotFound):
		return problemError(404, "zone_not_found", "Zone not found")
	case errors.Is(err, dns.ErrZoneUnsupported):
		return problemError(422, "unsupported_zone", providerRejectionDetail(err, "The server returned an unsupported zone"))
	case errors.Is(err, dns.ErrZoneValidation):
		return problemError(422, "zone_provider_validation_failed", providerRejectionDetail(err, "the DNS provider rejected the zone request"))
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "zone_upstream_failed", "The DNS provider could not provide the zone")
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "zone_upstream_timeout", "The DNS provider timed out")
	default:
		return preserveSessionError(err, problemError(503, "zone_service_unavailable", "Zone service is temporarily unavailable"))
	}
}

func dispatchProblem(err error, operation string) error {
	switch {
	case errors.Is(err, dns.ErrVersionRequired):
		return problemError(428, "dns_version_required", "Supply the original zone or record edit condition")
	case errors.Is(err, dns.ErrVersionMismatch):
		return problemError(412, "dns_version_mismatch", "The zone, record or connection changed. Review the current data before saving again.")
	case errors.Is(err, dns.ErrMemberConflict):
		return problemError(409, "dns_member_conflict", "The changes overlap another edit. Review the current RRset before saving again.")
	case errors.Is(err, dns.ErrNotDispatched):
		return problemError(503, "dns_not_dispatched", "The operation stopped before submission to the DNS provider")
	case errors.Is(err, dns.ErrZoneMutationUncertain):
		const code = "dns_provider_outcome_unknown"
		if errors.Is(err, dns.ErrZoneTimeout) {
			return problemError(504, code, "The DNS provider timed out")
		}
		detail := dns.ErrorDetail(err)
		if detail == "" {
			detail = "The DNS provider could not confirm the " + operation
		}
		return problemError(502, code, detail)
	default:
		return preserveSessionError(err, nil)
	}
}

func createZoneError(err error) error {
	if problem := dispatchProblem(err, "zone creation"); problem != nil {
		return problem
	}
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
		return problemError(422, "invalid_zone", providerRejectionDetail(err, "The zone request was rejected by the DNS provider"))
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "zone_upstream_timeout", "The DNS provider timed out")
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "zone_upstream_failed", "The DNS provider could not create the zone")
	default:
		return problemError(503, "zone_service_unavailable", "Zone service is temporarily unavailable")
	}
}

func updateZoneError(err error) error {
	if problem := dispatchProblem(err, "zone update"); problem != nil {
		return problem
	}
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_zone", "The zone request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to update zones")
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "zone_upstream_timeout", "The DNS provider timed out")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound):
		return problemError(404, "server_not_found", "Server not found")
	case errors.Is(err, dns.ErrZoneNotFound):
		return problemError(404, "zone_not_found", "Zone not found")
	case errors.Is(err, dns.ErrZoneConflict):
		return problemError(409, "zone_conflict", "The zone changed during the update")
	case errors.Is(err, dns.ErrZoneUnsupported), errors.Is(err, dns.ErrZoneValidation):
		return problemError(422, "invalid_zone", providerRejectionDetail(err, "The zone update was rejected by the DNS provider"))
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "zone_upstream_failed", "The DNS provider could not update the zone")
	default:
		return problemError(503, "zone_service_unavailable", "Zone service is temporarily unavailable")
	}
}

func deleteZoneError(err error) error {
	if problem := dispatchProblem(err, "zone deletion"); problem != nil {
		return problem
	}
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
		return problemError(422, "invalid_zone", providerRejectionDetail(err, "The zone deletion was rejected by the DNS provider"))
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "zone_upstream_timeout", "The DNS provider timed out")
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "zone_upstream_failed", "The DNS provider could not delete the zone")
	default:
		return problemError(503, "zone_service_unavailable", "Zone service is temporarily unavailable")
	}
}
