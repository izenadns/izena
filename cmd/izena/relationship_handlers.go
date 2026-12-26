package main

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

func relationshipError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, server.ErrServerConflict), errors.Is(err, server.ErrServerChanged), errors.Is(err, db.ErrDispatchBusy):
		return problemError(409, "server_relationship_conflict", "Check the current configuration, grants, exclusive transfer addresses and outstanding DNS operations.")
	case errors.Is(err, connector.ErrUnsupported), errors.Is(err, connector.ErrAuthentication), errors.Is(err, connector.ErrValidation):
		return problemError(422, "endpoint_rejected", "The endpoint could not be validated.")
	default:
		return preserveSessionError(err, updateServerError(err))
	}
}

func (h apiHandler) GetServerRelationships(ctx context.Context, request api.GetServerRelationshipsRequestObject) (api.GetServerRelationshipsResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	env, id := request.EnvironmentId, request.ServerId
	view, err := h.servers.Relationships(ctx, actor, env, id)
	if err != nil {
		return nil, relationshipError(err)
	}
	response := api.GetServerRelationships200JSONResponse{Revision: view.Revision, Members: []api.ServerMember{}, Listeners: append([]string{}, view.Listeners...), StorageConfirmed: view.StorageConfirmed}
	for _, member := range view.Members {
		response.Members = append(response.Members, api.ServerMember{Id: member.ID, Name: member.Name, ConfiguredFields: member.ConfiguredFields, Settings: member.Settings,
			LastTestCode: member.LastTestCode, LastTestStatus: (*api.ServerMemberLastTestStatus)(member.LastTestStatus), LastTestedAt: member.LastTestedAt})
	}
	return response, nil
}

func (h apiHandler) AttachServerMember(ctx context.Context, request api.AttachServerMemberRequestObject) (api.AttachServerMemberResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	body := request.Body
	if body == nil || !body.ConfirmStorage {
		return nil, relationshipError(server.ErrServerInput)
	}
	input := server.AttachInput{Revision: body.Revision, Name: body.Name, Connection: providerConfiguration(body.Connection)}
	endpoint, apply, err := h.servers.PrepareAttach(ctx, actor, request.EnvironmentId, request.ServerId, input)
	if err != nil {
		return nil, relationshipError(err)
	}
	if err = h.applyMemberChange(ctx, endpoint, apply); err != nil {
		return nil, err
	}
	return api.AttachServerMember204Response{}, nil
}

func (h apiHandler) UpdateServerMember(ctx context.Context, request api.UpdateServerMemberRequestObject) (api.UpdateServerMemberResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, relationshipError(server.ErrServerInput)
	}
	input := server.UpdateInput{Name: request.Body.Name}
	if request.Body.Connection != nil {
		configuration := providerConfiguration(*request.Body.Connection)
		input.Connection = &configuration
	}
	apply, err := h.servers.PrepareUpdateMember(ctx, actor, request.EnvironmentId, request.ServerId, request.EndpointId, request.Body.Revision, input)
	if err != nil {
		return nil, relationshipError(err)
	}
	if err = h.applyMemberChange(ctx, request.EndpointId, apply); err != nil {
		return nil, err
	}
	return api.UpdateServerMember204Response{}, nil
}

func (h apiHandler) RemoveServerMember(ctx context.Context, request api.RemoveServerMemberRequestObject) (api.RemoveServerMemberResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if err := h.servers.RemoveMember(ctx, actor, request.EnvironmentId, request.ServerId, request.EndpointId, request.Params.Revision); err != nil {
		return nil, relationshipError(err)
	}
	return api.RemoveServerMember204Response{}, nil
}

func (h apiHandler) ReplaceTransferListeners(ctx context.Context, request api.ReplaceTransferListenersRequestObject) (api.ReplaceTransferListenersResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if request.Body == nil || request.Body.Listeners == nil {
		return nil, relationshipError(server.ErrServerInput)
	}
	if err := h.servers.ReplaceListeners(ctx, actor, request.EnvironmentId, request.ServerId, request.Body.Revision, request.Body.Listeners); err != nil {
		return nil, relationshipError(err)
	}
	return api.ReplaceTransferListeners204Response{}, nil
}

func (h apiHandler) SetStorageConfirmation(ctx context.Context, request api.SetStorageConfirmationRequestObject) (api.SetStorageConfirmationResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, relationshipError(server.ErrServerInput)
	}
	apply, err := h.servers.PrepareConfirmation(ctx, actor, request.EnvironmentId, request.ServerId, request.Body.Revision, request.Body.Confirmed)
	if err != nil {
		return nil, relationshipError(err)
	}
	if err = h.applyMemberChange(ctx, uuid.Nil, apply); err != nil {
		return nil, err
	}
	return api.SetStorageConfirmation204Response{}, nil
}
