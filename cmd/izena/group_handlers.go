package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/group"
)

func (h apiHandler) ListGroups(ctx context.Context, request api.ListGroupsRequestObject) (api.ListGroupsResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	search, limit, offset := "", 0, 0
	if request.Params.Search != nil {
		search = *request.Params.Search
	}
	if request.Params.Limit != nil {
		limit = int(*request.Params.Limit)
	}
	if request.Params.Offset != nil {
		offset = int(*request.Params.Offset)
	}
	page, err := h.groups.List(ctx, actor, search, limit, offset)
	if err != nil {
		return nil, groupError(err, "list")
	}
	items := make([]api.Group, 0, len(page.Items))
	for _, item := range page.Items {
		items = append(items, groupResponse(item))
	}
	providers := make([]api.DirectoryGroupProvider, 0, len(page.DirectoryProviders))
	for _, provider := range page.DirectoryProviders {
		providers = append(providers, api.DirectoryGroupProvider(provider))
	}
	return api.ListGroups200JSONResponse(api.GroupPage{Items: items, Total: page.Total, Limit: int32(page.Limit), Offset: int32(page.Offset), DirectoryProviders: &providers}), nil //nolint:gosec // service bounds pagination
}

func (h apiHandler) CreateGroup(ctx context.Context, request api.CreateGroupRequestObject) (api.CreateGroupResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_group", "The group request is invalid")
	}
	description := ""
	if request.Body.Description != nil {
		description = *request.Body.Description
	}
	var source *group.DirectorySource
	if provided := request.Body.DirectorySource; provided != nil {
		source = &group.DirectorySource{Provider: string(provided.Provider), Group: provided.Group}
	}
	value, err := h.groups.Create(ctx, actor, request.Body.Name, description, source)
	if err != nil {
		if source != nil && errors.Is(err, group.ErrConflict) {
			return nil, problemError(409, "group_exists", "A group with that name or directory source already exists")
		}
		return nil, groupError(err, "create")
	}
	return api.CreateGroup201JSONResponse(groupResponse(value)), nil
}

func (h apiHandler) GetGroup(ctx context.Context, request api.GetGroupRequestObject) (api.GetGroupResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	value, err := h.groups.Get(ctx, actor, uuid.UUID(request.GroupId))
	if err != nil {
		return nil, groupError(err, "get")
	}
	return api.GetGroup200JSONResponse(groupResponse(value)), nil
}

func (h apiHandler) UpdateGroup(ctx context.Context, request api.UpdateGroupRequestObject) (api.UpdateGroupResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_group", "The group request is invalid")
	}
	value, err := h.groups.Update(ctx, actor, uuid.UUID(request.GroupId), request.Body.Name, request.Body.Description)
	if err != nil {
		return nil, groupError(err, "update")
	}
	return api.UpdateGroup200JSONResponse(groupResponse(value)), nil
}

func (h apiHandler) DeleteGroup(ctx context.Context, request api.DeleteGroupRequestObject) (api.DeleteGroupResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if err := h.groups.Delete(ctx, actor, uuid.UUID(request.GroupId)); err != nil {
		return nil, groupError(err, "delete")
	}
	return api.DeleteGroup204Response{}, nil
}

func (h apiHandler) ListGroupMembers(ctx context.Context, request api.ListGroupMembersRequestObject) (api.ListGroupMembersResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	values, err := h.groups.ListMembers(ctx, actor, uuid.UUID(request.GroupId))
	if err != nil {
		return nil, groupError(err, "list_members")
	}
	users := make([]api.User, 0, len(values))
	for _, user := range values {
		users = append(users, h.userResponse(user))
	}
	return api.ListGroupMembers200JSONResponse(users), nil
}

func (h apiHandler) ReplaceGroupMembers(ctx context.Context, request api.ReplaceGroupMembersRequestObject) (api.ReplaceGroupMembersResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_group_members", "The group member request is invalid")
	}
	value, err := h.groups.SetMembers(ctx, actor, uuid.UUID(request.GroupId), request.Body.UserIds)
	if err != nil {
		return nil, groupError(err, "replace_members")
	}
	return api.ReplaceGroupMembers200JSONResponse(groupResponse(value)), nil
}

func groupResponse(value group.Group) api.Group {
	result := api.Group{Id: value.ID, Name: value.Name, Description: value.Description, MemberIds: value.MemberIDs, CreatedAt: value.CreatedAt, UpdatedAt: value.UpdatedAt}
	if value.DirectoryProvider != "" {
		result.DirectorySource = &api.DirectoryGroupSource{Provider: api.DirectoryGroupProvider(value.DirectoryProvider), Group: value.DirectoryGroup}
	}
	return result
}

func groupError(err error, operation string) error {
	profileChange := operation == "create" || operation == "update"
	switch {
	case isForbidden(err):
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	case operation != "list" && operation != "create" && errors.Is(err, group.ErrNotFound):
		return problemError(404, "group_not_found", "Group not found")
	case operation == "list" && errors.Is(err, group.ErrInvalid):
		return problemError(400, "invalid_group_query", "The group query is invalid")
	case profileChange && errors.Is(err, group.ErrConflict):
		return problemError(409, "group_exists", "A group with that name already exists")
	case profileChange && errors.Is(err, group.ErrInvalid):
		return problemError(400, "invalid_group", "The group request is invalid")
	case operation == "replace_members" && errors.Is(err, authz.ErrDisabledGroupMember):
		return problemError(409, "disabled_member", "A disabled user cannot be added to a group")
	case operation == "replace_members" && errors.Is(err, group.ErrDirectoryManaged):
		return problemError(409, "directory_managed_group", "Membership is managed by the group's identity provider")
	case operation == "replace_members" && errors.Is(err, group.ErrInvalid):
		return problemError(400, "invalid_group_members", "The group member request is invalid")
	}
	code, detail := "group_service_unavailable", "The group service is temporarily unavailable"
	if operation == "list_members" || operation == "replace_members" {
		code, detail = "identity_service_unavailable", "The identity service is temporarily unavailable"
	}
	switch operation {
	case "list":
		return problemError(503, code, detail)
	case "create", "update":
		return preserveSessionError(err, problemError(503, code, detail))
	case "replace_members":
		return preserveSessionError(err, problemError(503, code, detail))
	default:
		return operationFallbackError(err, code, detail)
	}
}
