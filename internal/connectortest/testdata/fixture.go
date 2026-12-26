package main

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"unsafe"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
)

//go:wasmimport izena_connector_v1 read_input
func readInput(dst unsafe.Pointer, size uint32) uint32

//go:wasmimport izena_connector_v1 write_output
func writeOutput(src unsafe.Pointer, size uint32) uint32

//go:wasmimport izena_connector_v1 http_request
func httpRequest(src unsafe.Pointer, size uint32) uint32

//go:wasmimport izena_connector_v1 http_response
func httpResponse(dst unsafe.Pointer, size uint32) uint32

//go:wasmexport abi_version
func abiVersion() uint32 { return abi.Version }

//go:wasmexport run
func run(size uint32) uint32 {
	raw := make([]byte, size)
	if readInput(unsafe.Pointer(unsafe.SliceData(raw)), size) != 1 {
		return 0
	}
	var request abi.Request
	if err := json.Unmarshal(raw, &request); err != nil {
		return 0
	}
	result := dispatch(request)
	raw, err := abi.Marshal(result)
	if err != nil {
		return 0
	}
	return writeOutput(unsafe.Pointer(unsafe.SliceData(raw)), uint32(len(raw)))
}

func dispatch(request abi.Request) abi.Result {
	switch request.Operation {
	case abi.Describe:
		return success(abi.Manifest{
			Description: connector.Description{ID: "fixture", Name: "Fixture DNS", ConnectionFields: []connector.ConnectionField{
				{Key: "endpoint", URL: true},
				{Key: "ca"},
				{Key: "token", Secret: true, Editable: true},
			}},
			HTTP: abi.HTTPBinding{
				URLSetting:  "endpoint",
				CASetting:   "ca",
				Credentials: []abi.HTTPHeaderCredential{{Header: "Authorization", SecretField: "token", Prefix: "Bearer "}},
			},
		})
	case abi.PrepareSettings:
		if endpoint := request.Settings["endpoint"]; endpoint != "" {
			request.Settings["endpoint"] = strings.TrimRight(endpoint, "/")
		}
		return success(connector.PreparedSettings{Settings: request.Settings, TargetKey: request.Settings["endpoint"]})
	}

	method := "GET"
	parts := []string{string(request.Operation)}
	var query url.Values
	var body []byte
	switch request.Operation {
	case abi.ListZonesPage, abi.ListInventoryPage, abi.ListRecordsPage:
		var input connector.PageInput
		if err := json.Unmarshal(request.Input, &input); err != nil {
			return abi.Result{Error: abi.EncodeFailure(connector.ErrValidation)}
		}
		query = url.Values{"cursor": {input.Cursor}}
		if request.Operation == abi.ListRecordsPage {
			parts = append(parts, request.ZoneID)
			query.Set("limit", strconv.Itoa(input.Limit))
		}
	case abi.GetZone, abi.GetZoneInventory:
		query = url.Values{"id": {request.ZoneID}}
		if len(request.Input) > 0 {
			query.Set("features", string(request.Input))
		}
	case abi.UpdateZone:
		method, parts, body = "PATCH", append(parts, request.ZoneID), request.Input
	case abi.ReplaceRRset:
		method, parts, body = "PUT", append(parts, request.ZoneID), request.Input
	case abi.GetRRset, abi.DeleteRRset:
		parts = append(parts, request.ZoneID)
		query = url.Values{"name": {request.Name}, "type": {request.Type}}
		if request.Operation == abi.DeleteRRset {
			method = "DELETE"
		}
	case abi.GetZoneMetadata, abi.CheckZoneExists, abi.GetDNSSEC:
		parts = append(parts, request.ZoneID)
	case abi.SetDNSSEC:
		method, parts, body = "PUT", append(parts, request.ZoneID), request.Input
	case abi.DeleteZone:
		method, parts = "DELETE", append(parts, request.ZoneID)
	case abi.CreateZone:
		method, body = "POST", request.Input
	case abi.PatchZoneSettings:
		method, body = "PATCH", request.Input
	case abi.AxfrZone:
		method, parts = "POST", append(parts, request.ZoneID)
	case abi.NotifyZone:
		// Simulate a connector that tolerates an optional configuration
		// lookup failing before it sends the action.
		_ = dispatch(abi.Request{Operation: abi.GetZoneSettings})
		method, parts = "POST", append(parts, request.ZoneID)
	case abi.CreateRecord:
		method, parts, body = "POST", append(parts, request.ZoneID), request.Input
	case abi.GetRecord, abi.UpdateRecord, abi.DeleteRecord:
		parts = append(parts, request.ZoneID, request.RecordID)
		switch request.Operation {
		case abi.UpdateRecord:
			method, body = "PATCH", request.Input
		case abi.DeleteRecord:
			method = "DELETE"
		}
	}
	raw, _ := abi.Marshal(abi.HTTPRequest{
		Method: method, Parts: parts, Query: query, Body: body, Limit: 16 << 10,
	})
	size := httpRequest(unsafe.Pointer(unsafe.SliceData(raw)), uint32(len(raw)))
	raw = make([]byte, size)
	if size == 0 || httpResponse(unsafe.Pointer(unsafe.SliceData(raw)), size) != 1 {
		return abi.Result{Error: abi.EncodeFailure(connector.ErrUnavailable)}
	}
	var response abi.HTTPResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		return abi.Result{Error: abi.EncodeFailure(connector.ErrMalformed)}
	}
	if response.Error != nil {
		return abi.Result{Error: response.Error}
	}
	if response.Status >= 300 && response.Status < 400 {
		return abi.Result{Error: abi.EncodeFailure(&connector.Error{
			Kind: connector.ErrRedirect, Detail: string(response.Body),
		})}
	}
	var result abi.Result
	if err := json.Unmarshal(response.Body, &result); err != nil {
		return abi.Result{Error: abi.EncodeFailure(&connector.Error{
			Kind: connector.ErrMalformed, StatusCode: response.Status,
		})}
	}
	if request.Operation == abi.GetZoneInventory && request.ZoneID == "throttled" {
		// Keep the metadata already read when the first record page is deferred.
		_ = dispatch(abi.Request{Operation: abi.ListRecordsPage, ZoneID: request.ZoneID, Input: []byte("{}")})
	}
	return result
}

func success(value any) abi.Result {
	encoded, _ := abi.Marshal(value)
	return abi.Result{Value: encoded}
}

func main() {}
