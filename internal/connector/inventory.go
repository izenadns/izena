package connector

import (
	"context"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
)

// Only reactors advertising both inventory operations implement InventoryReader.
type inventoryClient struct{ *wasmClient }

func (c *inventoryClient) ListInventoryPage(ctx context.Context, input connector.PageInput) (connector.InventoryPage, error) {
	page, err := invokeWithInput[connector.InventoryPage](ctx, c.wasmClient, abi.Request{Operation: abi.ListInventoryPage}, input)
	if err == nil && page.Items == nil {
		return page, connector.ErrMalformed
	}
	return page, err
}

func (c *inventoryClient) GetZoneInventory(ctx context.Context, id string) (connector.Zone, []connector.IndividualRecord, error) {
	result, err := invoke[abi.ZoneInventory](ctx, c.reactor, c.transport, abi.Request{Operation: abi.GetZoneInventory, ZoneID: id})
	if err != nil && result.Zone.ID == "" {
		return connector.Zone{}, nil, err
	}
	if result.Zone.ID != id {
		return connector.Zone{}, nil, connector.ErrMalformed
	}
	if err == nil && result.Records.NextCursor == "" {
		return result.Zone, result.Records.Items, nil
	}
	if err == nil && result.RecordLimit <= 0 {
		return result.Zone, nil, connector.ErrMalformed
	}
	records, readErr := collectPages(ctx, result.RecordLimit, func(input connector.PageInput) (connector.Page[connector.IndividualRecord], error) {
		if input.Cursor == "" && input.Limit == result.RecordLimit {
			return result.Records, err
		}
		return c.ListRecordsPage(ctx, id, input)
	})
	return result.Zone, records, readErr
}

var _ connector.InventoryReader = (*inventoryClient)(nil)
