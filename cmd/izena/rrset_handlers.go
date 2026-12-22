package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/dns"
)

func (h apiHandler) ReplaceRRset(ctx context.Context, request api.ReplaceRRsetRequestObject) (api.ReplaceRRsetResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, problemError(400, "invalid_rrset", "The RRset request is invalid")
	}
	value, err := h.zones.ReplaceRRset(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, request.Params.IzenaExpectedVersion, dns.RRsetReplaceInput{
		Name: request.Body.Name, Type: request.Body.Type, TTL: request.Body.Ttl,
		AutomaticTTL: request.Body.AutomaticTtl != nil && *request.Body.AutomaticTtl,
		Records:      mapRRsetRecords(request.Body.Records), Comments: mapRRsetComments(request.Body.Comments),
	})
	if err != nil {
		return nil, replaceRRsetError(err)
	}
	return api.ReplaceRRset200JSONResponse(savedSetResponse(value)), nil
}

func savedSetResponse(value dns.SavedRRset) api.RRset {
	out := rrsetResponse(value.RRset)
	out.ResourceVersion = &value.ResourceVersion
	return out
}

func storedMember(v api.RRsetRecord) dns.Record {
	return dns.Record{Content: v.Content, Disabled: v.Disabled, Options: recordOptionsInput(v.Options)}
}

func (h apiHandler) PatchRRsetMembers(ctx context.Context, request api.PatchRRsetMembersRequestObject) (api.PatchRRsetMembersResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	if request.Body == nil {
		return nil, replaceRRsetError(dns.ErrZoneInput)
	}
	base := request.Body.Base
	if base.ResourceVersion != nil && *base.ResourceVersion != request.Params.IzenaExpectedVersion {
		return nil, replaceRRsetError(dns.ErrZoneInput)
	}
	patch := dns.MemberPatch{Base: dns.RRset{Name: base.Name, Type: base.Type, TTL: base.Ttl, AutomaticTTL: base.AutomaticTtl != nil && *base.AutomaticTtl, Comments: mapRRsetComments(base.Comments)}}
	for _, r := range base.Records {
		patch.Base.Records = append(patch.Base.Records, storedMember(r))
	}
	for _, change := range request.Body.Changes {
		var member dns.MemberChange
		if change.Original != nil {
			r := storedMember(*change.Original)
			member.Original = &r
		}
		if to := change.Replacement; to != nil {
			member.Replacement = &dns.Record{Content: to.Content, Options: recordOptionsInput(to.Options)}
		}
		patch.Changes = append(patch.Changes, member)
	}
	value, err := h.zones.PatchMembers(ctx, principal, request.EnvironmentId, request.ServerId, request.ZoneId, request.Params.IzenaExpectedVersion, patch)
	if err != nil {
		return nil, replaceRRsetError(err)
	}
	return api.PatchRRsetMembers200JSONResponse(savedSetResponse(value)), nil
}

func (h apiHandler) DeleteRRset(ctx context.Context, request api.DeleteRRsetRequestObject) (api.DeleteRRsetResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	if err := h.zones.DeleteRRset(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, request.Params.Name, request.Params.Type, request.Params.IzenaExpectedVersion); err != nil {
		return nil, deleteRRsetError(err)
	}
	return api.DeleteRRset204Response{}, nil
}

func mapRRsetRecords(values []api.RRsetRecordInput) []dns.Record {
	result := make([]dns.Record, 0, len(values))
	for _, value := range values {
		result = append(result, dns.Record{Content: value.Content, Options: recordOptionsInput(value.Options)})
	}
	return result
}

func mapRRsetComments(values []api.RRsetComment) []dns.Comment {
	result := make([]dns.Comment, 0, len(values))
	for _, value := range values {
		result = append(result, dns.Comment{Content: value.Content, Account: value.Account, ModifiedAt: value.ModifiedAt})
	}
	return result
}

func rrsetResponse(value dns.RRset) api.RRset {
	records := make([]api.RRsetRecord, 0, len(value.Records))
	for _, record := range value.Records {
		records = append(records, api.RRsetRecord{Content: record.Content, Disabled: record.Disabled, Options: recordOptionsResponse(record.Options)})
	}
	comments := make([]api.RRsetComment, 0, len(value.Comments))
	for _, comment := range value.Comments {
		comments = append(comments, api.RRsetComment{Content: comment.Content, Account: comment.Account, ModifiedAt: comment.ModifiedAt})
	}
	return api.RRset{Name: value.Name, Type: value.Type, Ttl: value.TTL, AutomaticTtl: &value.AutomaticTTL, Records: records, Comments: comments}
}

func replaceRRsetError(err error) error {
	if problem := dispatchProblem(err, "RRset replacement"); problem != nil {
		return problem
	}
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_rrset", "The RRset request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to replace RRsets")
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "rrset_upstream_timeout", "The DNS provider timed out")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound), errors.Is(err, dns.ErrZoneNotFound):
		return problemError(404, "rrset_not_found", "The zone or RRset was not found")
	case errors.Is(err, dns.ErrZoneUnsupported), errors.Is(err, dns.ErrZoneValidation):
		detail := providerRejectionDetail(err, "The RRset was rejected by the DNS provider.")
		return problemError(422, "invalid_rrset", detail)
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "rrset_upstream_failed", "The DNS provider could not replace the RRset")
	default:
		return problemError(503, "rrset_service_unavailable", "RRset service is temporarily unavailable")
	}
}

func deleteRRsetError(err error) error {
	if problem := dispatchProblem(err, "RRset deletion"); problem != nil {
		return problem
	}
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_rrset", "The RRset request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to delete RRsets")
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "rrset_upstream_timeout", "The DNS provider timed out")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound), errors.Is(err, dns.ErrZoneNotFound):
		return problemError(404, "rrset_not_found", "The zone or RRset was not found")
	case errors.Is(err, dns.ErrZoneUnsupported), errors.Is(err, dns.ErrZoneValidation):
		detail := providerRejectionDetail(err, "The RRset deletion was rejected by the DNS provider.")
		return problemError(422, "invalid_rrset", detail)
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "rrset_upstream_failed", "The DNS provider could not delete the RRset")
	default:
		return problemError(503, "rrset_service_unavailable", "RRset service is temporarily unavailable")
	}
}
