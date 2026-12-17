package main

import (
	"encoding/json"
	"net/url"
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
				{Key: "token", Secret: true},
			}},
			HTTP: abi.HTTPBinding{
				URLSetting:  "endpoint",
				CASetting:   "ca",
				Credentials: []abi.HTTPHeaderCredential{{Header: "Authorization", SecretField: "token", Prefix: "Bearer "}},
			},
		})
	case abi.PrepareSettings:
		return success(connector.PreparedSettings{Settings: request.Settings, TargetKey: request.Settings["endpoint"]})
	}

	method := "GET"
	parts := []string{string(request.Operation)}
	var query url.Values
	var body []byte
	switch request.Operation {
	case abi.ListZonesPage:
		var input connector.PageInput
		if err := json.Unmarshal(request.Input, &input); err != nil {
			return abi.Result{Error: abi.EncodeFailure(connector.ErrValidation)}
		}
		query = url.Values{"cursor": {input.Cursor}}
	case abi.GetZone:
		query = url.Values{"id": {request.ZoneID}}
	case abi.GetZoneMetadata, abi.CheckZoneExists, abi.GetDNSSEC:
		parts = append(parts, request.ZoneID)
	case abi.SetDNSSEC:
		method, parts, body = "PUT", append(parts, request.ZoneID), request.Input
	case abi.DeleteZone:
		method, parts = "DELETE", append(parts, request.ZoneID)
	case abi.CreateZone, abi.CreateRecord:
		method, body = "POST", request.Input
	case abi.PatchZoneSettings, abi.UpdateRecord:
		method, body = "PATCH", request.Input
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
	return result
}

func success(value any) abi.Result {
	encoded, _ := abi.Marshal(value)
	return abi.Result{Value: encoded}
}

func main() {}
