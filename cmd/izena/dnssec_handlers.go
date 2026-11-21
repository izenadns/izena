package main

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/dns"
)

func (h apiHandler) GetDNSSEC(ctx context.Context, request api.GetDNSSECRequestObject) (api.GetDNSSECResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	value, err := h.zones.GetDNSSEC(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId)
	if err != nil {
		return nil, getDNSSECError(err)
	}
	return api.GetDNSSEC200JSONResponse(dnssecResponse(value)), nil
}

func (h apiHandler) UpdateDNSSEC(ctx context.Context, request api.UpdateDNSSECRequestObject) (api.UpdateDNSSECResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_dnssec", "The DNSSEC request is invalid")
	}
	value, err := h.zones.UpdateDNSSEC(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, request.Body.Enabled)
	if err != nil {
		return nil, updateDNSSECError(err)
	}
	return api.UpdateDNSSEC200JSONResponse(dnssecResponse(value)), nil
}

func dnssecResponse(value dns.DNSSEC) api.DNSSEC {
	response := api.DNSSEC{Enabled: value.Enabled, Active: value.Active, Delegated: value.Delegated, KeysComplete: value.KeysComplete}
	if value.Keys == nil {
		return response
	}
	keys := make([]api.DNSSECKey, 0, len(value.Keys))
	for _, key := range value.Keys {
		mapped := api.DNSSECKey{
			Id:        key.ID,
			KeyType:   api.DNSSECKeyKeyType(key.KeyType),
			Active:    key.Active,
			Published: key.Published,
			Dnskey:    key.DNSKEY,
			KeyTag:    key.KeyTag,
			Algorithm: key.Algorithm,
			Bits:      key.Bits,
		}
		if key.DS != nil {
			ds := slices.Clone(key.DS)
			mapped.Ds = &ds
		}
		keys = append(keys, mapped)
	}
	response.Keys = &keys
	return response
}

func getDNSSECError(err error) error {
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_zone", "The zone request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view DNSSEC state")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound), errors.Is(err, dns.ErrZoneNotFound):
		return problemError(404, "zone_not_found", "Server or zone not found")
	case errors.Is(err, dns.ErrZoneUnsupported):
		return problemError(422, "dnssec_unsupported", providerRejectionDetail(err, "The server does not support DNSSEC status"))
	case errors.Is(err, dns.ErrZoneValidation):
		return problemError(422, "dnssec_rejected", providerRejectionDetail(err, "the DNS provider rejected the DNSSEC status request"))
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "dnssec_upstream_timeout", "The DNS provider timed out")
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "dnssec_upstream_failed", "The DNS provider could not provide DNSSEC state")
	default:
		return problemError(503, "dnssec_service_unavailable", "DNSSEC service is temporarily unavailable")
	}
}

func updateDNSSECError(err error) error {
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_dnssec", "The DNSSEC request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to change DNSSEC state")
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "dnssec_upstream_timeout", "The DNS provider timed out")
	case errors.Is(err, dns.ErrZoneMutationUncertain):
		return problemError(502, "dnssec_upstream_failed", "The DNS provider could not update DNSSEC state")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound), errors.Is(err, dns.ErrZoneNotFound):
		return problemError(404, "zone_not_found", "Server or zone not found")
	case errors.Is(err, dns.ErrZoneUnsupported):
		return problemError(422, "dnssec_unsupported", providerRejectionDetail(err, "The server does not support this DNSSEC operation"))
	case errors.Is(err, dns.ErrZoneValidation):
		return problemError(422, "dnssec_rejected", providerRejectionDetail(err, "the DNS provider rejected the DNSSEC operation"))
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "dnssec_upstream_failed", "The DNS provider could not update DNSSEC state")
	default:
		return problemError(503, "dnssec_service_unavailable", "DNSSEC service is temporarily unavailable")
	}
}
