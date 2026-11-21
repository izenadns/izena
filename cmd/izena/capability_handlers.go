package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/dns"
)

func (h apiHandler) GetServerCapabilities(ctx context.Context, request api.GetServerCapabilitiesRequestObject) (api.GetServerCapabilitiesResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	value, err := h.servers.GetCapabilities(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId))
	if err != nil {
		switch {
		case errors.Is(err, connector.ErrUnsupported):
			return nil, problemError(422, "unsupported_server", "The DNS provider could not identify a supported server")
		case errors.Is(err, connector.ErrTimeout):
			return nil, problemError(504, "server_upstream_timeout", "The upstream server timed out")
		case errors.Is(err, connector.ErrAuthentication), errors.Is(err, connector.ErrNotFound),
			errors.Is(err, connector.ErrMalformed), errors.Is(err, connector.ErrResponseTooLarge),
			errors.Is(err, connector.ErrUnavailable), errors.Is(err, connector.ErrTLS), errors.Is(err, connector.ErrRedirect):
			return nil, problemError(502, "server_upstream_failed", "The upstream server could not provide capabilities")
		default:
			return nil, getServerError(err)
		}
	}
	result := api.ServerCapabilities{
		Provider: value.Provider, ZoneKinds: zoneKindOptionsResponse(value.ZoneKinds),
		RecordTypes: dns.CreatableRecordTypes(value.RecordTypes, nil), CustomRecordTypes: false,
		Dnssec: dnssecCapabilitiesResponse(value.DNSSEC), Actions: actionCapabilitiesResponse(value.Actions),
	}
	if value.RecordModel != "" {
		model := api.ServerCapabilitiesRecordModel(value.RecordModel)
		result.RecordModel = &model
	}
	return api.GetServerCapabilities200JSONResponse(result), nil
}

func zoneCapabilitiesResponse(value *connector.ZoneCapabilities) *api.ZoneCapabilities {
	if value == nil {
		return nil
	}
	result := &api.ZoneCapabilities{
		RecordModel:     api.ZoneCapabilitiesRecordModel(value.RecordModel),
		UpdateZoneKinds: append([]string{}, value.UpdateZoneKinds...),
		DeleteZone:      value.DeleteZone,
		RecordTypes:     dns.CreatableRecordTypes(value.RecordTypes, value.ManagedRecordTypes), CustomRecordTypes: false,
		Dnssec: dnssecCapabilitiesResponse(value.DNSSEC), Actions: actionCapabilitiesResponse(value.Actions),
		ManagedRecordTypes: append([]string{}, value.ManagedRecordTypes...),
		WriteRrsets:        value.WriteRRsets, ViewSoa: value.ViewSOA, EditSoa: value.EditSOA,
		RecordComments: value.RecordComments,
		WriteRecords:   &value.WriteRecords,
	}
	if ttl := value.TTL; ttl != nil {
		result.Ttl = &api.TTLCapabilities{Minimum: ttl.Minimum, Maximum: ttl.Maximum, Automatic: ttl.Automatic}
	}
	if len(value.Settings) > 0 {
		settings := make([]api.ZoneSettingField, 0, len(value.Settings))
		for _, field := range value.Settings {
			settings = append(settings, api.ZoneSettingField{
				Key: field.Key, Label: field.Label, Kind: api.ZoneSettingFieldKind(field.Kind),
				Description: optionalStringPointer(field.Description), ReadOnly: field.ReadOnly,
				Resettable: field.Resettable, Options: settingChoicesResponse(field.Options),
			})
		}
		result.Settings = &settings
	}
	if value.MaxRecordComments > 0 {
		result.MaxRecordComments = &value.MaxRecordComments
	}
	if len(value.RecordOptions) > 0 {
		options := make([]api.RecordOption, 0, len(value.RecordOptions))
		for _, field := range value.RecordOptions {
			option := api.RecordOption{
				Key: field.Key, Label: field.Label, Kind: api.RecordOptionKind(field.Kind), ReadOnly: field.ReadOnly,
				Description: optionalStringPointer(field.Description), RequiresAutomaticTtl: field.RequiresAutomaticTTL,
				Options: settingChoicesResponse(field.Options),
			}
			if field.Create != nil {
				creation := &api.RecordOptionCreation{Default: recordOptionValueResponse(field.Create.Default)}
				if len(field.Create.Types) > 0 {
					creation.Types = &field.Create.Types
				}
				if len(field.Create.ExcludeTypes) > 0 {
					creation.ExcludeTypes = &field.Create.ExcludeTypes
				}
				option.Create = creation
			}
			options = append(options, option)
		}
		result.RecordOptions = &options
	}
	return result
}

func settingChoicesResponse(options []connector.SettingOption) *[]api.RecordOptionChoice {
	if len(options) == 0 {
		return nil
	}
	choices := make([]api.RecordOptionChoice, 0, len(options))
	for _, option := range options {
		choices = append(choices, api.RecordOptionChoice{Value: option.Value, Label: option.Label})
	}
	return &choices
}

func dnssecCapabilitiesResponse(value connector.DNSSECCapabilities) api.DNSSECCapabilities {
	return api.DNSSECCapabilities{Inspect: value.Inspect, KeyMetadata: value.KeyMetadata, Signing: api.DNSSECCapabilitiesSigning(value.Signing)}
}

func actionCapabilitiesResponse(values []connector.ZoneAction) []api.DNSAction {
	actions := make([]api.DNSAction, 0, len(values))
	for _, value := range values {
		actions = append(actions, api.DNSAction(value))
	}
	return actions
}

func zoneKindOptionsResponse(options []connector.ZoneKindOption) []api.ZoneKindOption {
	result := make([]api.ZoneKindOption, 0, len(options))
	for _, option := range options {
		fields := make([]api.ZoneCreationField, 0, len(option.Fields))
		for _, field := range option.Fields {
			fields = append(fields, api.ZoneCreationField{
				Key: field.Key, Label: field.Label, Required: field.Required,
				Description: optionalStringPointer(field.Description), Placeholder: optionalStringPointer(field.Placeholder),
			})
		}
		result = append(result, api.ZoneKindOption{Id: option.ID, Label: option.Label, Fields: fields})
	}
	return result
}
