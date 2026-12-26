package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/requestcontext"
)

type wasmClient struct {
	reactor   *reactor
	transport *httpConnection
}

// Only the host knows whether the connector handed a write to HTTP.
type preflightError struct{ error }

func (e preflightError) Unwrap() error         { return e.error }
func (preflightError) MutationAttempted() bool { return false }

func invoke[T any](ctx context.Context, host *reactor, transport *httpConnection, request abi.Request) (value T, err error) {
	if canMutate(request.Operation) && requestcontext.SharedRouteLost(ctx) {
		return value, preflightError{connector.ErrUnavailable}
	}
	call, err := host.run(ctx, transport, request)
	if call != nil && call.wrote {
		// The host records the write attempt even if the guest traps or fails
		// to serialize its result. The service uses this for uncertainty.
		if update, ok := any(&value).(*connector.ZoneUpdateResult); ok {
			defer func() { update.Attempted = true }()
		}
	}
	// Inventory may already have read the zone before the records request
	// was deferred. The host's cooldown still takes precedence below.
	if err == nil && (call.deferred == nil || request.Operation == abi.GetZoneInventory) {
		value, err = decodeResult[T](call.output, transport)
	}
	if call != nil {
		err = call.resultError(err)
	}
	if detail, ok := any(&value).(*abi.ZoneDetail); ok && err == nil && call.endpoint != nil && len(call.request.Input) == 0 {
		flags := detail.BackendFeatures
		if len(flags) > 0 && len(flags) <= 512 && !transport.containsCredential(flags) {
			call.endpoint.storeFeatures(requestcontext.ZoneFeaturesRevision(ctx), call.featureStart, flags)
		}
	}
	if err != nil && canMutate(request.Operation) && (call == nil || !call.wrote) {
		err = preflightError{err}
	}
	return value, err
}

// A post-write verification failure leaves the outcome uncertain. Only a
// lost connection should take a shared endpoint out of service.
func (call *invocation) resultError(err error) error {
	if call.deferred != nil {
		if call.wrote {
			return &connector.Error{Kind: connector.ErrUnavailable, Code: "readback_deferred"}
		}
		return call.deferred
	}
	if call.transportLoss != nil && (!call.wrote || errors.Is(err, connector.ErrUnavailable)) {
		return call.transportLoss
	}
	return err
}

func decodeResult[T any](output []byte, transport *httpConnection) (value T, err error) {
	var result *abi.Result
	if err := json.Unmarshal(output, &result); err != nil || result == nil {
		return value, connector.ErrMalformed
	}
	if len(result.Value) == 0 || bytes.Equal(result.Value, []byte("null")) {
		if _, emptyResult := any(&value).(*struct{}); result.Error == nil && !emptyResult {
			return value, connector.ErrMalformed
		}
	} else if err := json.Unmarshal(result.Value, &value); err != nil {
		var zero T
		return zero, connector.ErrMalformed
	}
	if result.Error != nil && transport != nil {
		if transport.containsCredential([]byte(result.Error.Detail)) {
			result.Error.Detail = ""
		}
		if transport.containsCredential([]byte(result.Error.Code)) {
			result.Error.Code = ""
		}
	}
	return value, result.Error.Decode()
}

func mutate[T any](ctx context.Context, c *wasmClient, operation abi.Operation, zoneID string, value any) (T, error) {
	return invokeWithInput[T](ctx, c, abi.Request{Operation: operation, ZoneID: zoneID}, value)
}

func invokeWithInput[T any](ctx context.Context, c *wasmClient, request abi.Request, value any) (T, error) {
	raw, err := abi.Marshal(value)
	if err != nil {
		var zero T
		return zero, connector.ErrValidation
	}
	request.Input = raw
	return invoke[T](ctx, c.reactor, c.transport, request)
}

func (c *wasmClient) Probe(ctx context.Context) (connector.Profile, error) {
	return invoke[connector.Profile](ctx, c.reactor, c.transport, abi.Request{Operation: abi.Probe})
}

func (c *wasmClient) ProbeBackground(ctx context.Context, timeout time.Duration) (connector.Profile, error) {
	return c.Probe(requestcontext.WithBackgroundProbe(ctx, timeout))
}

func (c *wasmClient) Capabilities(ctx context.Context) (connector.ServerCapabilities, error) {
	return invoke[connector.ServerCapabilities](ctx, c.reactor, c.transport, abi.Request{Operation: abi.Capabilities})
}

func (c *wasmClient) ListZonesPage(ctx context.Context, input connector.PageInput) (connector.Page[connector.ZoneMetadata], error) {
	return invokeWithInput[connector.Page[connector.ZoneMetadata]](ctx, c, abi.Request{Operation: abi.ListZonesPage}, input)
}

func (c *wasmClient) GetZone(ctx context.Context, id string) (connector.Zone, error) {
	detail, err := invoke[abi.ZoneDetail](ctx, c.reactor, c.transport, abi.Request{Operation: abi.GetZone, ZoneID: id})
	return detail.Zone, err
}

func (c *wasmClient) GetZoneMetadata(ctx context.Context, id string) (connector.ZoneMetadata, error) {
	return invoke[connector.ZoneMetadata](ctx, c.reactor, c.transport, abi.Request{Operation: abi.GetZoneMetadata, ZoneID: id})
}

func (c *wasmClient) CheckZoneExists(ctx context.Context, id string) error {
	return c.action(ctx, abi.CheckZoneExists, id)
}

func (c *wasmClient) CreateZone(ctx context.Context, input connector.ZoneCreateInput) (connector.Zone, error) {
	return mutate[connector.Zone](ctx, c, abi.CreateZone, "", input)
}

func (c *wasmClient) UpdateZone(ctx context.Context, id string, input connector.ZoneUpdateInput) (connector.ZoneUpdateResult, error) {
	// The guest can return an attempted update alongside a classified failure.
	return mutate[connector.ZoneUpdateResult](ctx, c, abi.UpdateZone, id, input)
}

func (c *wasmClient) DeleteZone(ctx context.Context, id string) error {
	return c.action(ctx, abi.DeleteZone, id)
}

func (c *wasmClient) GetZoneSettings(ctx context.Context, zoneID string) (connector.ZoneSettings, error) {
	return invoke[connector.ZoneSettings](ctx, c.reactor, c.transport, abi.Request{Operation: abi.GetZoneSettings, ZoneID: zoneID})
}

func (c *wasmClient) PatchZoneSettings(ctx context.Context, zoneID string, patch connector.ZoneSettingsPatch) error {
	_, err := mutate[struct{}](ctx, c, abi.PatchZoneSettings, zoneID, patch)
	return err
}

func (c *wasmClient) GetRRset(ctx context.Context, id, name, rrType string) (connector.RRset, error) {
	return invoke[connector.RRset](ctx, c.reactor, c.transport, abi.Request{Operation: abi.GetRRset, ZoneID: id, Name: name, Type: rrType})
}

func (c *wasmClient) ReplaceRRset(ctx context.Context, id string, input connector.RRsetReplaceInput) error {
	_, err := mutate[struct{}](ctx, c, abi.ReplaceRRset, id, input)
	return err
}

func (c *wasmClient) DeleteRRset(ctx context.Context, id, name, rrType string) error {
	_, err := invoke[struct{}](ctx, c.reactor, c.transport, abi.Request{Operation: abi.DeleteRRset, ZoneID: id, Name: name, Type: rrType})
	return err
}

func (c *wasmClient) ListRRsetsPage(ctx context.Context, zoneID string, input connector.PageInput) (connector.Page[connector.RRset], error) {
	return invokeWithInput[connector.Page[connector.RRset]](ctx, c, abi.Request{Operation: abi.ListRRsetsPage, ZoneID: zoneID}, input)
}

func (c *wasmClient) ListRecords(ctx context.Context, zoneID string) ([]connector.IndividualRecord, error) {
	return collectPages(ctx, recordPageSize, func(input connector.PageInput) (connector.Page[connector.IndividualRecord], error) {
		return c.ListRecordsPage(ctx, zoneID, input)
	})
}

func (c *wasmClient) ListRecordsPage(ctx context.Context, zoneID string, input connector.PageInput) (connector.Page[connector.IndividualRecord], error) {
	return invokeWithInput[connector.Page[connector.IndividualRecord]](ctx, c, abi.Request{Operation: abi.ListRecordsPage, ZoneID: zoneID}, input)
}

func (c *wasmClient) GetRecord(ctx context.Context, zoneID, recordID string) (connector.IndividualRecord, error) {
	return invoke[connector.IndividualRecord](ctx, c.reactor, c.transport, abi.Request{Operation: abi.GetRecord, ZoneID: zoneID, RecordID: recordID})
}

func (c *wasmClient) CreateRecord(ctx context.Context, zoneID string, input connector.IndividualRecordInput) (connector.IndividualRecord, error) {
	return mutate[connector.IndividualRecord](ctx, c, abi.CreateRecord, zoneID, input)
}

func (c *wasmClient) UpdateRecord(ctx context.Context, zoneID, recordID string, input connector.IndividualRecordInput) (connector.IndividualRecord, error) {
	return invokeWithInput[connector.IndividualRecord](ctx, c, abi.Request{Operation: abi.UpdateRecord, ZoneID: zoneID, RecordID: recordID}, input)
}

func (c *wasmClient) DeleteRecord(ctx context.Context, zoneID, recordID string) error {
	_, err := invoke[struct{}](ctx, c.reactor, c.transport, abi.Request{Operation: abi.DeleteRecord, ZoneID: zoneID, RecordID: recordID})
	return err
}

const (
	recordPageSize = 1000
	smallPageSize  = 100
)

func collectPages[T any](ctx context.Context, limit int, read func(connector.PageInput) (connector.Page[T], error)) ([]T, error) {
	items, err := readPages(limit, read)
	if errors.Is(err, connector.ErrResponseTooLarge) && limit > smallPageSize && ctx.Err() == nil {
		// Never combine an oversized traversal's prefix or cursor with a new scan.
		return readPages(smallPageSize, read)
	}
	return items, err
}

// Each page gets its own invocation and HTTP call budget.
func readPages[T any](limit int, read func(connector.PageInput) (connector.Page[T], error)) ([]T, error) {
	input := connector.PageInput{Limit: limit}
	items := make([]T, 0)
	seen := make(map[string]struct{})
	for {
		page, err := read(input)
		if err != nil {
			if input.Cursor != "" && errors.Is(err, connector.ErrUnsupported) {
				return nil, connector.ErrMalformed
			}
			return nil, err
		}
		if page.Items == nil {
			return nil, connector.ErrMalformed
		}
		items = append(items, page.Items...)
		if page.NextCursor == "" {
			return items, nil
		}
		if _, exists := seen[page.NextCursor]; exists {
			return nil, connector.ErrMalformed
		}
		seen[page.NextCursor] = struct{}{}
		input.Cursor = page.NextCursor
	}
}

func (c *wasmClient) GetDNSSEC(ctx context.Context, id string) (connector.DNSSEC, error) {
	return invoke[connector.DNSSEC](ctx, c.reactor, c.transport, abi.Request{Operation: abi.GetDNSSEC, ZoneID: id})
}

func (c *wasmClient) SetDNSSEC(ctx context.Context, id string, enabled bool) error {
	_, err := mutate[struct{}](ctx, c, abi.SetDNSSEC, id, enabled)
	return err
}

func (c *wasmClient) RectifyZone(ctx context.Context, id string) error {
	return c.action(ctx, abi.RectifyZone, id)
}

func (c *wasmClient) NotifyZone(ctx context.Context, id string) error {
	return c.action(ctx, abi.NotifyZone, id)
}

func (c *wasmClient) AxfrZone(ctx context.Context, id string) error {
	return c.action(ctx, abi.AxfrZone, id)
}

func (c *wasmClient) InvalidateZoneCache(ctx context.Context, apex string) error {
	if !c.transport.zoneCache {
		return connector.ErrUnsupported
	}
	_, err := invoke[struct{}](requestcontext.WithBackgroundWork(ctx), c.reactor, c.transport,
		abi.Request{Operation: abi.InvalidateZoneCache, Name: apex})
	return err
}

func (c *wasmClient) action(ctx context.Context, op abi.Operation, id string) error {
	_, err := invoke[struct{}](ctx, c.reactor, c.transport, abi.Request{Operation: op, ZoneID: id})
	return err
}

var (
	_ connector.Client                     = (*wasmClient)(nil)
	_ connector.IndividualRecordOperations = (*wasmClient)(nil)
	_ connector.PaginatedReadOperations    = (*wasmClient)(nil)
	_ connector.ZoneSettingsOperations     = (*wasmClient)(nil)
	_ connector.ZoneCacheInvalidator       = (*wasmClient)(nil)
)
