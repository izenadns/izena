package connector

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/tetratelabs/wazero/api"
)

func exchangeHTTP(ctx context.Context, module api.Module, offset, size uint32) uint32 {
	call, _ := ctx.Value(callKey{}).(*invocation)
	if call == nil || call.deferred != nil || call.transport == nil || call.response != nil ||
		call.httpCalls >= maxHTTPCalls || size == 0 || size > abi.MaxMessageBytes {
		return 0
	}
	data, ok := module.Memory().Read(offset, size)
	if !ok {
		return 0
	}
	var request abi.HTTPRequest
	if err := json.Unmarshal(data, &request); err != nil {
		return 0
	}
	var response abi.HTTPResponse
	if !allowedRequest(call, request) {
		response.Error = abi.EncodeFailure(&connector.Error{Kind: connector.ErrValidation, Code: "connector_http_scope"})
	} else {
		call.httpCalls++
		result, err := call.transport.exchange(ctx, call.request.Operation, request)
		call.deferRequest(err, !readMethod(request.Method))
		response = result
		response.Error = abi.EncodeFailure(err)
	}
	encoded, err := abi.Marshal(response)
	if err != nil || len(encoded) > abi.MaxMessageBytes {
		return 0
	}
	call.response = encoded
	return uint32(len(encoded)) //nolint:gosec // checked against MaxMessageBytes above
}

func allowedRequest(call *invocation, request abi.HTTPRequest) bool {
	if len(request.Body) > maxHTTPBody || request.Limit < 1 || request.Limit > maxHTTPBody {
		return false
	}
	if readMethod(request.Method) {
		return len(request.Body) == 0
	}
	if call.wrote || !canMutate(call.request.Operation) {
		return false
	}
	switch request.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func readMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

func canMutate(op abi.Operation) bool {
	switch op {
	case abi.CreateZone, abi.UpdateZone, abi.DeleteZone, abi.SetDNSSEC, abi.ReplaceRRset,
		abi.DeleteRRset, abi.CreateRecord, abi.UpdateRecord, abi.DeleteRecord,
		abi.PatchZoneSettings, abi.RectifyZone, abi.NotifyZone, abi.AxfrZone:
		return true
	default:
		return false
	}
}
