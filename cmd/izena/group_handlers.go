package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/group"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func (h apiHandler) ListGroups(ctx context.Context, request api.ListGroupsRequestObject) (api.ListGroupsResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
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
		return nil, listGroupsError(err)
	}
	items := make([]api.Group, 0, len(page.Items))
	for _, item := range page.Items {
		items = append(items, groupResponse(item))
	}
	return api.ListGroups200JSONResponse(api.GroupPage{Items: items, Total: page.Total, Limit: int32(page.Limit), Offset: int32(page.Offset)}), nil //nolint:gosec // service bounds pagination
}

func (h apiHandler) CreateGroup(ctx context.Context, request api.CreateGroupRequestObject) (api.CreateGroupResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_group", "The group request is invalid")
	}
	description := ""
	if request.Body.Description != nil {
		description = *request.Body.Description
	}
	value, err := h.groups.Create(ctx, actor, request.Body.Name, description)
	if err != nil {
		return nil, createGroupError(err)
	}
	return api.CreateGroup201JSONResponse(groupResponse(value)), nil
}

func (h apiHandler) GetGroup(ctx context.Context, request api.GetGroupRequestObject) (api.GetGroupResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	value, err := h.groups.Get(ctx, actor, uuid.UUID(request.GroupId))
	if err != nil {
		return nil, getGroupError(err)
	}
	return api.GetGroup200JSONResponse(groupResponse(value)), nil
}

func (h apiHandler) UpdateGroup(ctx context.Context, request api.UpdateGroupRequestObject) (api.UpdateGroupResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_group", "The group request is invalid")
	}
	value, err := h.groups.Update(ctx, actor, uuid.UUID(request.GroupId), request.Body.Name, request.Body.Description)
	if err != nil {
		return nil, updateGroupError(err)
	}
	return api.UpdateGroup200JSONResponse(groupResponse(value)), nil
}

func (h apiHandler) DeleteGroup(ctx context.Context, request api.DeleteGroupRequestObject) (api.DeleteGroupResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if err := h.groups.Delete(ctx, actor, uuid.UUID(request.GroupId)); err != nil {
		return nil, deleteGroupError(err)
	}
	return api.DeleteGroup204Response{}, nil
}

func (h apiHandler) ListGroupMembers(ctx context.Context, request api.ListGroupMembersRequestObject) (api.ListGroupMembersResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	values, err := h.groups.ListMembers(ctx, actor, uuid.UUID(request.GroupId))
	if err != nil {
		return nil, listGroupMembersError(err)
	}
	users := make([]api.User, 0, len(values))
	for _, user := range values {
		users = append(users, h.userResponse(user))
	}
	return api.ListGroupMembers200JSONResponse(users), nil
}

func (h apiHandler) ReplaceGroupMembers(ctx context.Context, request api.ReplaceGroupMembersRequestObject) (api.ReplaceGroupMembersResponseObject, error) {
	actor, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, problemError(400, "invalid_group_members", "The group member request is invalid")
	}
	value, err := h.groups.SetMembers(ctx, actor, uuid.UUID(request.GroupId), request.Body.UserIds)
	if err != nil {
		return nil, replaceGroupMembersError(err)
	}
	return api.ReplaceGroupMembers200JSONResponse(groupResponse(value)), nil
}

func groupResponse(value group.Group) api.Group {
	ids := make([]openapi_types.UUID, 0, len(value.MemberIDs))
	for _, id := range value.MemberIDs {
		ids = append(ids, openapi_types.UUID(id))
	}
	return api.Group{Id: openapi_types.UUID(value.ID), Name: value.Name, Description: value.Description, MemberIds: ids, CreatedAt: value.CreatedAt, UpdatedAt: value.UpdatedAt}
}

// The response wrappers below keep transport status mapping explicit. Service
// errors never escape as JSON implementation details.
func listGroupsError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, group.ErrInvalid) {
		return problemError(400, "invalid_group_query", "The group query is invalid")
	}
	return problemError(503, "group_service_unavailable", "The group service is temporarily unavailable")
}

func createGroupError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, group.ErrConflict) {
		return problemError(409, "group_exists", "A group with that name already exists")
	}
	if errors.Is(err, group.ErrInvalid) {
		return problemError(400, "invalid_group", "The group request is invalid")
	}
	return preserveSessionError(err, problemError(503, "group_service_unavailable", "The group service is temporarily unavailable"))
}

func getGroupError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, group.ErrNotFound) {
		return problemError(404, "group_not_found", "Group not found")
	}
	return operationFallbackError(err, "group_service_unavailable", "The group service is temporarily unavailable")
}

func updateGroupError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, group.ErrNotFound) {
		return problemError(404, "group_not_found", "Group not found")
	}
	if errors.Is(err, group.ErrConflict) {
		return problemError(409, "group_exists", "A group with that name already exists")
	}
	if errors.Is(err, group.ErrInvalid) {
		return problemError(400, "invalid_group", "The group request is invalid")
	}
	return preserveSessionError(err, problemError(503, "group_service_unavailable", "The group service is temporarily unavailable"))
}

func deleteGroupError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, group.ErrNotFound) {
		return problemError(404, "group_not_found", "Group not found")
	}
	if errors.Is(err, authz.ErrLastOwner) {
		return problemError(409, "last_owner", "The last environment owner cannot be removed")
	}
	if errors.Is(err, authz.ErrLastGlobalAdmin) {
		return problemError(409, "last_global_admin", "The last global administrator cannot be removed")
	}
	return operationFallbackError(err, "group_service_unavailable", "The group service is temporarily unavailable")
}

func listGroupMembersError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, group.ErrNotFound) {
		return problemError(404, "group_not_found", "Group not found")
	}
	return operationFallbackError(err, "identity_service_unavailable", "The identity service is temporarily unavailable")
}

func replaceGroupMembersError(err error) error {
	if isForbidden(err) {
		return problemError(403, "forbidden", "You are not allowed to manage identities")
	}
	if errors.Is(err, group.ErrNotFound) {
		return problemError(404, "group_not_found", "Group not found")
	}
	if errors.Is(err, authz.ErrDisabledGroupMember) {
		return problemError(409, "disabled_member", "A disabled user cannot be added to a group")
	}
	if errors.Is(err, group.ErrInvalid) {
		return problemError(400, "invalid_group_members", "The group member request is invalid")
	}
	if errors.Is(err, authz.ErrLastOwner) {
		return problemError(409, "last_owner", "The last environment owner cannot be removed")
	}
	if errors.Is(err, authz.ErrLastGlobalAdmin) {
		return problemError(409, "last_global_admin", "The last global administrator cannot be removed")
	}
	return preserveSessionError(err, problemError(503, "identity_service_unavailable", "The identity service is temporarily unavailable"))
}
