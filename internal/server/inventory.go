package server

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/providerlimit"
)

const (
	// DNSSEC states are the census vocabulary for a zone's signing configuration.
	DNSSECSigned      = "signed"
	DNSSECUnsigned    = "unsigned"
	DNSSECUnknown     = "unknown"
	DNSSECDeferred    = "deferred"
	DNSSECUnavailable = "unavailable"
)

// ServerInventory is one server's current DNS estate, counted in place.
// It keeps zone identity and record totals. Record names and contents stay
// with the provider.
type ServerInventory struct {
	Zones         []InventoryZone
	RecordModel   string
	DetailOrder   []int // Positions to visit in the complete, ordered listing.
	RetryAfter    time.Duration
	transportLost bool
}

// InventoryZone is one zone on a server.
type InventoryZone struct {
	ID       string
	Name     string
	Kind     string
	DNSSEC   string
	Counts   *ZoneCounts // nil until measured.
	Transfer *connector.Transfer
	Serial   *int64
}

type inventorySource interface {
	Capabilities(context.Context) (connector.ServerCapabilities, error)
	ListZonesPage(context.Context, connector.PageInput) (connector.Page[connector.ZoneMetadata], error)
	GetZone(context.Context, string) (connector.Zone, error)
}

// Checkpoint selects which zones to count. The returned context can
// stop detail without losing the listing. Retire a disputed sample as
// soon as it is known, before a later read can lose the endpoint.
type InventoryProgress struct {
	Checkpoint    func(*ServerInventory) (context.Context, error)
	SerialChanged func(id string) error
}

// One work claim stays on one endpoint. Quarantining a lost endpoint
// invalidates the claim, so only a new claim can restart on its peer.
func (s *Service) ReadServerInventory(ctx context.Context, record db.ServerRecord, progress InventoryProgress) (ServerInventory, error) {
	return readMember(ctx, s, record, uuid.Nil, func(endpoint uuid.UUID, client connector.Client) (ServerInventory, error) {
		inventory, err := readServerInventory(ctx, client, progress)
		if len(record.Members) > 0 && ctx.Err() == nil && (inventory.transportLost || TransportFailure(err)) {
			if lost := s.MarkTransportLoss(ctx, record, endpoint); lost != nil {
				return ServerInventory{}, lost
			}
			return ServerInventory{}, ErrServerChanged
		}
		return inventory, err
	})
}

func readServerInventory(ctx context.Context, client inventorySource, progress InventoryProgress) (ServerInventory, error) {
	reader, ok := client.(connector.InventoryReader)
	if !ok {
		capabilities, err := client.Capabilities(ctx)
		if err != nil {
			return ServerInventory{}, err
		}
		model := capabilities.RecordModel
		if model == "" {
			model = connector.RecordModelRRsets
		}
		reader = standardInventory{client, model}
	}
	inventory, err := readCatalog(ctx, reader)
	if err != nil {
		return ServerInventory{}, err
	}
	detail, err := progress.Checkpoint(&inventory)
	if err != nil {
		return ServerInventory{}, err
	}
	for _, i := range inventory.DetailOrder {
		if detail.Err() != nil {
			break
		}
		zone := &inventory.Zones[i]
		err := inventory.countZoneRecords(detail, reader, zone, progress.SerialChanged)
		if err != nil {
			var deferred *providerlimit.Deferred
			switch {
			case errors.Is(err, connector.ErrNotFound):
				return ServerInventory{}, &InventoryConflict{ID: zone.ID}
			case errors.As(err, &deferred):
				inventory.RetryAfter = deferred.RetryAfter
			case detail.Err() != nil, errors.Is(err, connector.ErrTimeout), errors.Is(err, connector.ErrUnavailable):
				inventory.transportLost = detail.Err() == nil && TransportFailure(err)
			default:
				return ServerInventory{}, err
			}
			break
		}
	}
	return inventory, nil
}

var errCatalogChanged = errors.New("DNS inventory changed during collection")

// InventoryConflict identifies a live contradiction after the metadata
// checkpoint. A changed serial alone does not dispute membership.
type InventoryConflict struct {
	ID, Name   string
	CountsOnly bool
}

func (*InventoryConflict) Error() string { return errCatalogChanged.Error() }
func (*InventoryConflict) Unwrap() error { return errCatalogChanged }

func readCatalog(ctx context.Context, reader connector.InventoryReader) (ServerInventory, error) {
	var model connector.RecordModel
	zones := map[string]InventoryZone{}
	seen := map[string]bool{}
	var cursor string
	for {
		if err := ctx.Err(); err != nil {
			return ServerInventory{}, err
		}
		page, err := reader.ListInventoryPage(ctx, connector.PageInput{Limit: maxZonePageSize, Cursor: cursor})
		if err != nil {
			return ServerInventory{}, err
		}
		if page.RecordModel != connector.RecordModelRRsets && page.RecordModel != connector.RecordModelIndividual {
			return ServerInventory{}, connector.ErrMalformed
		}
		if model != "" && model != page.RecordModel {
			return ServerInventory{}, connector.ErrMalformed
		}
		model = page.RecordModel
		for _, metadata := range page.Items {
			if !authz.ValidZoneID(metadata.ID) {
				return ServerInventory{}, connector.ErrMalformed
			}
			zone := InventoryZone{
				ID: metadata.ID, Name: inventoryName(metadata.Name), Transfer: metadata.Transfer, Serial: metadata.Serial,
				Kind: inventoryLabel(metadata.Kind), DNSSEC: dnssecState(metadata.DNSSEC, metadata.DNSSECUnavailable, metadata.DNSSECDeferred),
			}
			if previous, exists := zones[metadata.ID]; exists && (previous.Name != zone.Name || previous.Kind != zone.Kind ||
				previous.DNSSEC != zone.DNSSEC ||
				!SameSerial(previous.Serial, zone.Serial) || !sameTransfer(previous.Transfer, zone.Transfer)) {
				return ServerInventory{}, errCatalogChanged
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
	return ServerInventory{Zones: sortedZones(zones), RecordModel: string(model)}, nil
}

func SameSerial(a, b *int64) bool {
	return a == b || a != nil && b != nil && *a == *b
}

// SerialChanged requires two positive observations. Providers may omit
// the serial on either listing or exact reads.
func SerialChanged(a, b *int64) bool {
	return a != nil && b != nil && *a != *b
}

func sameTransfer(a, b *connector.Transfer) bool {
	return a == b || a != nil && b != nil && a.Role == b.Role && a.Class == b.Class && a.View == b.View && a.Unique == b.Unique && slices.Equal(a.Sources, b.Sources)
}

// Connectors without the optional inventory operations use ordinary reads.
type standardInventory struct {
	inventorySource
	model connector.RecordModel
}

func (c standardInventory) ListInventoryPage(ctx context.Context, input connector.PageInput) (connector.InventoryPage, error) {
	page, err := c.ListZonesPage(ctx, input)
	return connector.InventoryPage{RecordModel: c.model, Page: page}, err
}

func (c standardInventory) GetZoneInventory(ctx context.Context, id string) (connector.Zone, []connector.IndividualRecord, error) {
	zone, err := c.GetZone(ctx, id)
	if c.model == connector.RecordModelRRsets && zone.RRsets == nil {
		zone.RRsets = []connector.RRset{}
	}
	if err != nil || c.model != connector.RecordModelIndividual {
		return zone, nil, err
	}
	lister, ok := c.inventorySource.(connector.IndividualRecordOperations)
	if !ok {
		return zone, nil, connector.ErrUnsupported
	}
	records, err := lister.ListRecords(ctx, id)
	if records == nil && err == nil {
		records = []connector.IndividualRecord{}
	}
	return zone, records, err
}

func (inv *ServerInventory) countZoneRecords(ctx context.Context, client connector.InventoryReader, zone *InventoryZone, serialChanged func(string) error) error {
	loaded, listed, err := client.GetZoneInventory(ctx, zone.ID)
	mismatch := loaded.ID != "" && loaded.ID != zone.ID || loaded.Name != "" && !strings.EqualFold(inventoryName(loaded.Name), zone.Name) ||
		loaded.Kind != "" && inventoryLabel(loaded.Kind) != zone.Kind || !sameTransfer(loaded.Transfer, zone.Transfer)
	changed := SerialChanged(loaded.Serial, zone.Serial)
	if err == nil && mismatch {
		return &InventoryConflict{ID: zone.ID, Name: loaded.Name}
	}
	if changed && !mismatch && (err == nil || loaded.ID == zone.ID) {
		// The zone serial is already known when a later records page fails.
		if err := serialChanged(zone.ID); err != nil {
			return err
		}
		if err == nil {
			return nil
		}
	}
	// A partial read can establish signing only for the listed version.
	if err != nil && (loaded.ID != zone.ID || mismatch || changed) {
		loaded = connector.Zone{}
	}
	if loaded.DNSSEC != nil && !loaded.DNSSECUnavailable {
		zone.DNSSEC = dnssecState(loaded.DNSSEC, false, false)
	}
	// Skip a malformed or unsupported zone. An interruption leaves even
	// deferred signing unchanged unless the signing read itself succeeded.
	if err != nil && !errors.Is(err, connector.ErrMalformed) && !errors.Is(err, connector.ErrResponseTooLarge) &&
		!errors.Is(err, connector.ErrUnsupported) && !errors.Is(err, connector.ErrValidation) && !errors.Is(err, connector.ErrConflict) {
		return err
	}
	if loaded.DNSSECUnavailable || zone.DNSSEC == DNSSECDeferred {
		zone.DNSSEC = dnssecState(nil, loaded.DNSSECUnavailable || err != nil, false)
	}
	model := connector.RecordModel(inv.RecordModel)
	if err != nil || loaded.RecordInventoryIncomplete || model == connector.RecordModelIndividual && listed == nil || model == connector.RecordModelRRsets && loaded.RRsets == nil {
		return nil
	}
	zone.Counts = ProjectZoneCounts(model, loaded.RRsets, listed, loaded.PublishedRRsets)
	return nil
}

func dnssecState(enabled *bool, unavailable, deferred bool) string {
	if unavailable {
		return DNSSECUnavailable
	}
	if deferred {
		return DNSSECDeferred
	}
	if enabled == nil {
		return DNSSECUnknown
	}
	if *enabled {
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
	if value == "" || strings.TrimSpace(value) != value || len(value) > 254 || strings.ContainsAny(value, "\r\n") {
		return "unknown"
	}
	return value
}

func sortedZones(zones map[string]InventoryZone) []InventoryZone {
	result := slices.Collect(maps.Values(zones))
	slices.SortFunc(result, func(a, b InventoryZone) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	return result
}
