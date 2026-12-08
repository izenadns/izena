package server

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/db"
)

const (
	// DNSSEC states are the census vocabulary for a zone's signing configuration.
	DNSSECSigned   = "signed"
	DNSSECUnsigned = "unsigned"
	DNSSECUnknown  = "unknown"
)

// ServerInventory is one server's current DNS estate, counted in place.
// It keeps zone identity and record totals. Record names and contents stay
// with the provider.
type ServerInventory struct {
	Zones       []InventoryZone
	Records     []InventoryRecord
	RecordModel string
	Incomplete  bool
}

// InventoryZone is one zone on a server.
type InventoryZone struct {
	ID                string
	Name              string
	Kind              string
	DNSSEC            string
	RecordsIncomplete bool
}

// InventoryRecord is how many stored entries of one model and type a zone has.
type InventoryRecord struct {
	ZoneID   string
	ZoneName string
	Model    string
	Type     string
	Count    int64
}

type inventorySource interface {
	Capabilities(context.Context) (connector.ServerCapabilities, error)
	ListZonesPage(context.Context, connector.PageInput) (connector.Page[connector.ZoneMetadata], error)
	GetZone(context.Context, string) (connector.Zone, error)
}

// ReadServerInventory counts the live zones and records of one connection.
func (s *Service) ReadServerInventory(ctx context.Context, record db.ServerRecord) (ServerInventory, error) {
	client, err := s.clientFromRecord(record)
	if err != nil {
		return ServerInventory{}, err
	}
	return readServerInventory(ctx, client)
}

func readServerInventory(ctx context.Context, client inventorySource) (ServerInventory, error) {
	capabilities, err := client.Capabilities(ctx)
	if err != nil {
		return ServerInventory{}, err
	}
	model := capabilities.RecordModel
	if model == "" {
		model = connector.RecordModelRRsets
	}
	zones := map[string]InventoryZone{}
	records := map[recordCountKey]int64{}
	var incomplete bool
	seen := map[string]bool{}
	var cursor string
	for {
		if err := ctx.Err(); err != nil {
			return ServerInventory{}, err
		}
		page, err := client.ListZonesPage(ctx, connector.PageInput{Limit: maxZonePageSize, Cursor: cursor})
		if err != nil {
			return ServerInventory{}, err
		}
		for _, metadata := range page.Items {
			if _, exists := zones[metadata.ID]; exists {
				continue
			}
			zone := InventoryZone{
				ID: metadata.ID, Name: inventoryName(metadata.Name),
				Kind: inventoryLabel(metadata.Kind), DNSSEC: dnssecState(metadata),
			}
			var zoneIncomplete, zoneDeleted bool
			if err := countZoneRecords(ctx, client, model, zone, records, &zoneIncomplete, &zoneDeleted); err != nil {
				return ServerInventory{}, err
			}
			if zoneDeleted {
				continue
			}
			zone.RecordsIncomplete = zoneIncomplete
			if zoneIncomplete {
				incomplete = true
			}
			zones[metadata.ID] = zone
		}
		if page.NextCursor == "" {
			break
		}
		if page.NextCursor == cursor || seen[page.NextCursor] {
			return ServerInventory{}, connector.ErrMalformed
		}
		seen[page.NextCursor] = true
		cursor = page.NextCursor
	}
	return ServerInventory{Zones: zoneCounts(zones), Records: recordCounts(records), RecordModel: string(model), Incomplete: incomplete}, nil
}

func countZoneRecords(ctx context.Context, client inventorySource, model connector.RecordModel, zone InventoryZone, records map[recordCountKey]int64, incomplete, deleted *bool) error {
	loaded, err := client.GetZone(ctx, zone.ID)
	if err != nil {
		return classifyZoneInventoryError(ctx, err, incomplete, deleted)
	}
	if loaded.RecordInventoryIncomplete {
		*incomplete = true
	}
	var listed []connector.IndividualRecord
	if model == connector.RecordModelIndividual {
		lister, ok := client.(connector.IndividualRecordOperations)
		if !ok {
			*incomplete = true
			return nil
		}
		listed, err = lister.ListRecords(ctx, zone.ID)
		if err != nil {
			return classifyZoneInventoryError(ctx, err, incomplete, deleted)
		}
	}
	projected := ProjectZoneCounts(model, loaded.RRsets, listed, loaded.PublishedRRsets)
	for typ, count := range projected.RecordsByType {
		if count > 0 {
			records[recordCountKey{zoneID: zone.ID, zoneName: zone.Name, model: string(connector.RecordModelIndividual), typ: typ}] += count
		}
	}
	for typ, count := range projected.RRsetsByType {
		if count > 0 {
			records[recordCountKey{zoneID: zone.ID, zoneName: zone.Name, model: string(connector.RecordModelRRsets), typ: typ}] += count
		}
	}
	return nil
}

func classifyZoneInventoryError(ctx context.Context, err error, incomplete, deleted *bool) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	switch {
	case errors.Is(err, connector.ErrNotFound):
		*deleted = true
		return nil
	case errors.Is(err, connector.ErrMalformed),
		errors.Is(err, connector.ErrResponseTooLarge),
		errors.Is(err, connector.ErrUnsupported),
		errors.Is(err, connector.ErrValidation),
		errors.Is(err, connector.ErrConflict):
		*incomplete = true
		return nil
	default:
		return err
	}
}

func dnssecState(metadata connector.ZoneMetadata) string {
	if metadata.DNSSECUnavailable || metadata.DNSSEC == nil {
		return DNSSECUnknown
	}
	if *metadata.DNSSEC {
		return DNSSECSigned
	}
	return DNSSECUnsigned
}

func inventoryLabel(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 64 {
		return "unknown"
	}
	return value
}

func inventoryName(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 253 || strings.ContainsAny(value, "\r\n") {
		return "unknown"
	}
	return value
}

type recordCountKey struct{ zoneID, zoneName, model, typ string }

func zoneCounts(zones map[string]InventoryZone) []InventoryZone {
	result := make([]InventoryZone, 0, len(zones))
	for _, zone := range zones {
		result = append(result, zone)
	}
	slices.SortFunc(result, func(a, b InventoryZone) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	return result
}

func recordCounts(counts map[recordCountKey]int64) []InventoryRecord {
	result := make([]InventoryRecord, 0, len(counts))
	for key, count := range counts {
		result = append(result, InventoryRecord{
			ZoneID: key.zoneID, ZoneName: key.zoneName, Model: key.model, Type: key.typ, Count: count,
		})
	}
	slices.SortFunc(result, func(a, b InventoryRecord) int {
		return cmp.Or(cmp.Compare(a.ZoneName, b.ZoneName), cmp.Compare(a.ZoneID, b.ZoneID), cmp.Compare(a.Model, b.Model), cmp.Compare(a.Type, b.Type))
	})
	return result
}
