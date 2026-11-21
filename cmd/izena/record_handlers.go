package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/dns"
)

func (h apiHandler) CreateRecord(ctx context.Context, request api.CreateRecordRequestObject) (api.CreateRecordResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, recordMutationError(dns.ErrZoneInput)
	}
	record, err := h.zones.CreateRecord(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, mapRecordInput(*request.Body))
	if err != nil {
		return nil, recordMutationError(err)
	}
	return api.CreateRecord201JSONResponse(dnsRecordResponse(record)), nil
}

func (h apiHandler) UpdateRecord(ctx context.Context, request api.UpdateRecordRequestObject) (api.UpdateRecordResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if request.Body == nil {
		return nil, recordMutationError(dns.ErrZoneInput)
	}
	record, err := h.zones.UpdateRecord(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, request.RecordId, mapRecordInput(*request.Body))
	if err != nil {
		return nil, recordMutationError(err)
	}
	return api.UpdateRecord200JSONResponse(dnsRecordResponse(record)), nil
}

func (h apiHandler) DeleteRecord(ctx context.Context, request api.DeleteRecordRequestObject) (api.DeleteRecordResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	if err := h.zones.DeleteRecord(ctx, principal, uuid.UUID(request.EnvironmentId), uuid.UUID(request.ServerId), request.ZoneId, request.RecordId); err != nil {
		return nil, recordMutationError(err)
	}
	return api.DeleteRecord204Response{}, nil
}

func mapRecordInput(value api.DNSRecordInput) connector.IndividualRecordInput {
	input := connector.IndividualRecordInput{
		Name: value.Name, Type: value.Type, TTL: value.Ttl,
		Content:  value.Content,
		Comments: make([]connector.Comment, 0, len(value.Comments)),
	}
	if value.AutomaticTtl != nil {
		input.AutomaticTTL = *value.AutomaticTtl
	}
	for _, comment := range value.Comments {
		input.Comments = append(input.Comments, connector.Comment{Content: comment.Content, Account: comment.Account, ModifiedAt: comment.ModifiedAt})
	}
	input.Options = recordOptionsInput(value.Options)
	return input
}

func dnsRecordResponse(value connector.IndividualRecord) api.DNSRecord {
	record := api.DNSRecord{
		Id: value.ID, Name: value.Name, Type: value.Type, Ttl: value.TTL,
		Content: value.Content, Disabled: value.Disabled,
		Comments: make([]api.RRsetComment, 0, len(value.Comments)),
	}
	if value.AutomaticTTL {
		record.AutomaticTtl = &value.AutomaticTTL
	}
	for _, comment := range value.Comments {
		record.Comments = append(record.Comments, api.RRsetComment{Content: comment.Content, Account: comment.Account, ModifiedAt: comment.ModifiedAt})
	}
	record.Options = recordOptionsResponse(value.Options)
	return record
}

func recordOptionsInput(values *map[string]api.RecordOptionValue) map[string]connector.SettingValue {
	if values == nil {
		return nil
	}
	result := make(map[string]connector.SettingValue, len(*values))
	for key, option := range *values {
		result[key] = connector.SettingValue{String: option.String, Boolean: option.Boolean, Integer: option.Integer, StringList: option.StringList}
	}
	return result
}

func recordOptionsResponse(values map[string]connector.SettingValue) *map[string]api.RecordOptionValue {
	if len(values) == 0 {
		return nil
	}
	result := make(map[string]api.RecordOptionValue, len(values))
	for key, option := range values {
		result[key] = recordOptionValueResponse(option)
	}
	return &result
}

func recordOptionValueResponse(option connector.SettingValue) api.RecordOptionValue {
	return api.RecordOptionValue{String: option.String, Boolean: option.Boolean, Integer: option.Integer, StringList: option.StringList}
}

func recordMutationError(err error) error {
	switch {
	case errors.Is(err, dns.ErrZoneInput):
		return problemError(400, "invalid_record", "The DNS record request is invalid")
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to manage DNS records in this zone")
	case errors.Is(err, dns.ErrZoneTimeout):
		return problemError(504, "record_upstream_timeout", "The DNS provider timed out")
	case errors.Is(err, dns.ErrZoneMutationUncertain):
		return problemError(502, "record_upstream_failed", "The DNS provider could not confirm the record change")
	case errors.Is(err, dns.ErrServerNotFound), errors.Is(err, authz.ErrNotFound), errors.Is(err, dns.ErrZoneNotFound):
		return problemError(404, "record_not_found", "The zone or DNS record was not found")
	case errors.Is(err, dns.ErrZoneConflict):
		return problemError(409, "record_conflict", providerRejectionDetail(err, "The DNS record conflicts with an existing record."))
	case errors.Is(err, dns.ErrZoneUnsupported), errors.Is(err, dns.ErrZoneValidation):
		return problemError(422, "invalid_record", providerRejectionDetail(err, "The DNS record request was rejected by the provider."))
	case errors.Is(err, dns.ErrZoneAuthentication), errors.Is(err, dns.ErrZoneMalformed), errors.Is(err, dns.ErrZoneUnavailable):
		return problemError(502, "record_upstream_failed", "The DNS provider could not change the record")
	default:
		return preserveSessionError(err, problemError(503, "record_service_unavailable", "DNS record service is temporarily unavailable"))
	}
}
