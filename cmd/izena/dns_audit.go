package main

import (
	"context"
	"strconv"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/db"
)

var dnsMutations = map[string]auditMutationPolicy{
	"attachServerMember":       {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", DomainOwned: true},
	"updateServerMember":       {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", DomainOwned: true},
	"removeServerMember":       {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", Transactional: true},
	"replaceTransferListeners": {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", Transactional: true},
	"setStorageConfirmation":   {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", DomainOwned: true},
	"createServer":             {Action: audit.ActionServerCreate, ResourceType: "server"},
	"updateServer":             {Action: audit.ActionServerUpdate, ResourceType: "server", ResourceIDParameter: "server_id", Transactional: true},
	"testServer":               {Action: audit.ActionServerTest, ResourceType: "server", ResourceIDParameter: "server_id"},
	"deleteServer":             {Action: audit.ActionServerDetach, ResourceType: "server", ResourceIDParameter: "server_id"},
	"createZone":               {Action: audit.ActionZoneCreate, ResourceType: "zone", DomainOwned: true},
	"updateZone":               {Action: audit.ActionZoneUpdate, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
	"patchZoneSettings":        {Action: audit.ActionZoneUpdate, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
	"deleteZone":               {Action: audit.ActionZoneDelete, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
	"createRecord":             {Action: audit.ActionRecordCreate, ResourceType: "record", DomainOwned: true},
	"updateRecord":             {Action: audit.ActionRecordUpdate, ResourceType: "record", ResourceIDParameter: "record_id", DomainOwned: true},
	"deleteRecord":             {Action: audit.ActionRecordDelete, ResourceType: "record", ResourceIDParameter: "record_id", DomainOwned: true},
	"patchRRsetMembers":        {Action: audit.ActionRRsetReplace, ResourceType: "rrset", DomainOwned: true},
	"replaceRRset":             {Action: audit.ActionRRsetReplace, ResourceType: "rrset", DomainOwned: true},
	"deleteRRset":              {Action: audit.ActionRRsetDelete, ResourceType: "rrset", DomainOwned: true},
	"updateDNSSEC":             {Action: audit.ActionDNSSECUpdate, ResourceType: "dnssec", ResourceIDParameter: "zone_id", DomainOwned: true},
	"rectifyZone":              {Action: audit.ActionZoneRectify, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
	"notifyZone":               {Action: audit.ActionZoneNotify, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
	"axfrZone":                 {Action: audit.ActionZoneAXFR, ResourceType: "zone", ResourceIDParameter: "zone_id", DomainOwned: true},
}

func dnsOperationDetails(input *audit.Input, op string, params map[string]string) {
	switch op {
	case "attachServerMember", "updateServerMember", "removeServerMember", "replaceTransferListeners", "setStorageConfirmation":
		input.Details = audit.Details{"operation": op}
		if endpoint := auditPathID(params["endpoint_id"]); endpoint != nil {
			input.Details["endpoint_id"] = endpoint.String()
		}
	}
}

func dnsRequestDetails(input *audit.Input, value any) {
	switch req := value.(type) {
	case api.SetStorageConfirmationRequestObject:
		if req.Body != nil {
			input.Details["storage_confirmed"] = strconv.FormatBool(req.Body.Confirmed)
		}
	case api.TestServerRequestObject:
		if req.Params.EndpointId != nil {
			input.Details = audit.Details{"operation": "testServer", "endpoint_id": req.Params.EndpointId.String()}
		}
	}
}

func dnsFailureCode(result any) string {
	if serverTest, ok := result.(api.TestServer200JSONResponse); ok && serverTest.Status == api.ServerTestResultStatusFailed {
		if serverTest.Code != nil && *serverTest.Code != "" {
			return *serverTest.Code
		}
		return "server_test_failed"
	}
	return ""
}

func completeDNSAudit(completion *audit.Completion, result any) {
	details := completion.Details
	switch response := result.(type) {
	case api.CreateServer201JSONResponse:
		parent := db.ServerParent(response.Id)
		completion.Parent = &parent
		details["parent_kind"] = parent.Kind
		details["parent_id"] = parent.ID.String()
		details["parent_name"] = response.Name
		details["parent_provider"] = response.Provider
		details["resource_name"] = response.Name
	case api.TestServer200JSONResponse:
		details["status"] = string(response.Status)
		if response.Code != nil && *response.Code != "" {
			details["test_code"] = *response.Code
		}
	}
}

// Validate the member before acquiring the transaction lock.
// Only the local change and its audit commit together.
func (h apiHandler) applyMemberChange(ctx context.Context, endpoint uuid.UUID, apply func(context.Context) error) error {
	marker, _ := ctx.Value(auditMiddlewareMarkerKey{}).(*auditMiddlewareMarker)
	if marker == nil || h.audits == nil {
		return audit.ErrAuditUnavailable
	}
	input := marker.input
	if endpoint != uuid.Nil {
		input.Details["endpoint_id"] = endpoint.String()
	}
	audit.MarkRequestRecorded(ctx)
	_, err := auditTransaction(ctx, h.audits.Writer(), input, func(ctx context.Context) (any, error) {
		return nil, relationshipError(apply(ctx))
	})
	return err
}
