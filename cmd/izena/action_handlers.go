package main

import (
	"context"
	"errors"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/dns"
)

func (h apiHandler) RectifyZone(ctx context.Context, request api.RectifyZoneRequestObject) (api.RectifyZoneResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	result, err := h.zones.RunZoneAction(ctx, principal, request.EnvironmentId, request.ServerId, request.ZoneId, request.Params.IzenaExpectedVersion, request.Params.EndpointId, connector.ActionRectify)
	if err != nil {
		return nil, actionError(err)
	}
	return api.RectifyZone200JSONResponse(actionResultResponse(result)), nil
}

func (h apiHandler) NotifyZone(ctx context.Context, request api.NotifyZoneRequestObject) (api.NotifyZoneResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	result, err := h.zones.RunZoneAction(ctx, principal, request.EnvironmentId, request.ServerId, request.ZoneId, request.Params.IzenaExpectedVersion, request.Params.EndpointId, connector.ActionNotify)
	if err != nil {
		return nil, actionError(err)
	}
	return api.NotifyZone200JSONResponse(actionResultResponse(result)), nil
}

func (h apiHandler) AxfrZone(ctx context.Context, request api.AxfrZoneRequestObject) (api.AxfrZoneResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	result, err := h.zones.RunZoneAction(ctx, principal, request.EnvironmentId, request.ServerId, request.ZoneId, request.Params.IzenaExpectedVersion, request.Params.EndpointId, connector.ActionAXFR)
	if err != nil {
		return nil, actionError(err)
	}
	return api.AxfrZone200JSONResponse(actionResultResponse(result)), nil
}

func actionResultResponse(value dns.ActionResult) api.ActionResult {
	return api.ActionResult{Status: api.ActionResultStatus(value.Status)}
}

func actionProblem(err error) (status int, code, detail string) {
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return 400, "invalid_zone", "The zone request is invalid"
	case errors.Is(err, authz.ErrForbidden):
		return 403, "forbidden", "You are not allowed to operate on this zone"
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound), errors.Is(err, dns.ErrZoneNotFound):
		return 404, "zone_not_found", "Server or zone not found"
	case errors.Is(err, dns.ErrZoneConflict):
		return 409, "zone_action_conflict", "The zone action conflicts with the DNS provider’s current state"
	case errors.Is(err, dns.ErrZoneUnsupported):
		return 422, "zone_action_unsupported", providerRejectionDetail(err, "The server or zone does not support this action")
	case errors.Is(err, dns.ErrZoneValidation):
		return 422, "zone_action_rejected", providerRejectionDetail(err, "the DNS provider rejected the zone action")
	case errors.Is(err, dns.ErrZoneTimeout):
		return 504, "zone_action_timeout", "The DNS provider timed out"
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return 502, "zone_action_failed", "The DNS provider could not complete the zone action"
	default:
		return 503, "action_service_unavailable", "Zone action service is temporarily unavailable"
	}
}

func actionError(err error) error {
	if problem := dispatchProblem(err, "zone action"); problem != nil {
		return problem
	}
	return problemError(actionProblem(err))
}
