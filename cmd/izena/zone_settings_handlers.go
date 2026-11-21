package main

import (
	"context"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
)

func (h apiHandler) GetZoneSettings(ctx context.Context, request api.GetZoneSettingsRequestObject) (api.GetZoneSettingsResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	settings, err := h.zones.GetZoneSettings(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId)
	if err != nil {
		return nil, getZoneError(err)
	}
	return api.GetZoneSettings200JSONResponse(zoneSettingsResponse(settings)), nil
}

func (h apiHandler) PatchZoneSettings(ctx context.Context, request api.PatchZoneSettingsRequestObject) (api.PatchZoneSettingsResponseObject, error) {
	if request.Body == nil {
		return nil, problemError(400, "invalid_zone_settings", "The zone settings request is invalid")
	}
	patch := connector.ZoneSettingsPatch{Set: recordOptionsInput(request.Body.Set)}
	if request.Body.Reset != nil {
		patch.Reset = *request.Body.Reset
	}
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	settings, err := h.zones.PatchZoneSettings(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, patch)
	if err != nil {
		return nil, updateZoneError(err)
	}
	return api.PatchZoneSettings200JSONResponse(zoneSettingsResponse(settings)), nil
}

func zoneSettingsResponse(settings connector.ZoneSettings) api.ZoneSettings {
	values := make(map[string]api.RecordOptionValue, len(settings.Values))
	for key, value := range settings.Values {
		values[key] = recordOptionValueResponse(value)
	}
	return api.ZoneSettings{Values: values}
}
