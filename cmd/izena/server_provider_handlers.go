package main

import (
	"context"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/server"
)

func (h apiHandler) ListServerProviders(ctx context.Context, _ api.ListServerProvidersRequestObject) (api.ListServerProvidersResponseObject, error) {
	if _, ok := requestPrincipal(ctx); !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if h.servers == nil {
		return nil, problemError(503, "server_service_unavailable", "Server service is temporarily unavailable")
	}
	providers := h.servers.ProviderDescriptions()
	result := make(api.ListServerProviders200JSONResponse, 0, len(providers))
	for _, provider := range providers {
		fields := make([]api.ServerProviderField, 0, len(provider.ConnectionFields))
		for _, field := range provider.ConnectionFields {
			fields = append(fields, providerFieldResponse(field))
		}
		result = append(result, api.ServerProvider{Id: provider.ID, Name: provider.Name, Fields: fields})
	}
	return result, nil
}

func providerFieldResponse(field connector.ConnectionField) api.ServerProviderField {
	result := api.ServerProviderField{
		Key: field.Key, Label: field.Label, Input: api.Text, Required: field.Required, Secret: field.Secret,
		WriteOnly: field.WriteOnly || field.Secret, Editable: field.Editable,
		Description: optionalStringPointer(field.Help), Placeholder: optionalStringPointer(field.Placeholder),
		ClearLabel: optionalStringPointer(field.ClearLabel), ClearDescription: optionalStringPointer(field.ClearDescription),
	}
	switch {
	case field.Secret:
		result.Input = api.Password
		result.Placeholder = nil
	case field.Multiline:
		result.Input = api.Textarea
	case field.URL:
		result.Input = api.Url
	}
	if !result.WriteOnly {
		result.DefaultValue = optionalStringPointer(field.Default)
	}
	if field.MaxLength > 0 {
		result.MaxLength = &field.MaxLength
	}
	return result
}

func providerConfiguration(input api.ServerConnectionConfiguration) server.ProviderConfiguration {
	result := server.ProviderConfiguration{Provider: input.Provider}
	if input.Settings != nil {
		result.Settings = *input.Settings
	}
	if input.Secrets != nil {
		result.Secrets = *input.Secrets
	}
	return result
}
