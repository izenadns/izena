package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/providerlimit"
)

type inventoryClient struct {
	connector.IndividualRecordOperations
	capabilities connector.ServerCapabilities
	pages        []connector.Page[connector.ZoneMetadata]
	zones        map[string]connector.Zone
	zoneErrs     map[string]error
	records      map[string][]connector.IndividualRecord
	recordErrs   map[string]error
	page         int
	visits       int
}

func (c *inventoryClient) Capabilities(context.Context) (connector.ServerCapabilities, error) {
	return c.capabilities, nil
}

func (c *inventoryClient) ListZonesPage(_ context.Context, input connector.PageInput) (connector.Page[connector.ZoneMetadata], error) {
	if c.page >= len(c.pages) {
		return connector.Page[connector.ZoneMetadata]{}, nil
	}
	page := c.pages[c.page]
	c.page++
	if input.Limit != maxZonePageSize {
		return connector.Page[connector.ZoneMetadata]{}, connector.ErrValidation
	}
	return page, nil
}

func (c *inventoryClient) GetZone(_ context.Context, id string) (connector.Zone, error) {
	c.visits++
	if err, ok := c.zoneErrs[id]; ok {
		return connector.Zone{}, err
	}
	return c.zones[id], nil
}

func (c *inventoryClient) ListRecords(_ context.Context, zoneID string) ([]connector.IndividualRecord, error) {
	if err, ok := c.recordErrs[zoneID]; ok {
		return nil, err
	}
	return c.records[zoneID], nil
}

func allDetails(t *testing.T) InventoryProgress {
	return InventoryProgress{
		Checkpoint: func(list *ServerInventory) (context.Context, error) {
			for i := range list.Zones {
				list.DetailOrder = append(list.DetailOrder, i)
			}
			return t.Context(), nil
		},
		SerialChanged: func(id string) error { return fmt.Errorf("unexpected serial change for %s", id) },
	}
}

func TestReadServerInventoryCountsZonesRRsetsAndRecords(t *testing.T) {
	signed := true
	client := &inventoryClient{
		capabilities: connector.ServerCapabilities{RecordModel: connector.RecordModelRRsets},
		pages: []connector.Page[connector.ZoneMetadata]{{
			Items: []connector.ZoneMetadata{
				{ID: "one", Name: "one.example.", Kind: "Native", DNSSEC: &signed},
				{ID: "two", Name: "two.example.", Kind: "Native"},
			},
		}},
		zones: map[string]connector.Zone{
			"one": {
				RRsets: []connector.RRset{
					{Type: "A", Records: []connector.Record{{Content: "192.0.2.1"}, {Content: "192.0.2.2"}}},
					{Type: "AAAA", Records: []connector.Record{{Content: "2001:db8::1"}}},
				},
			},
			"two": {
				RecordInventoryIncomplete: true,
				RRsets: []connector.RRset{
					{Type: "A", Records: []connector.Record{{Content: "192.0.2.9"}}},
				},
			},
		},
	}

	inventory, err := readServerInventory(t.Context(), client, allDetails(t))
	if err != nil {
		t.Fatal(err)
	}
	want := &ZoneCounts{RecordsByType: map[string]int64{"A": 2, "AAAA": 1}, RRsetsByType: map[string]int64{"A": 1, "AAAA": 1}}
	if len(inventory.Zones) != 2 || inventory.Zones[0].DNSSEC != DNSSECSigned || !reflect.DeepEqual(inventory.Zones[0].Counts, want) ||
		inventory.Zones[1].ID != "two" || inventory.Zones[1].Counts != nil {
		t.Fatalf("partial zone included or complete zone lost: %+v", inventory.Zones)
	}
}

func TestReadServerInventoryCountsIndividualRecordsAndPublishedRRsets(t *testing.T) {
	client := &inventoryClient{
		capabilities: connector.ServerCapabilities{RecordModel: connector.RecordModelIndividual},
		pages:        []connector.Page[connector.ZoneMetadata]{{Items: []connector.ZoneMetadata{{ID: "one", Name: "one.example.", Kind: "Primary"}}}},
		zones: map[string]connector.Zone{
			"one": {
				PublishedRRsets: []connector.PublishedRRset{
					{Name: "one.example.", Type: "SOA", Records: []string{"ns1.example. hostmaster.example. 1 3600 600 86400 60"}},
					{Name: "one.example.", Type: "NS", Records: []string{"ns1.example.", "ns2.example."}},
				},
			},
		},
		records: map[string][]connector.IndividualRecord{
			"one": {
				{IndividualRecordInput: connector.IndividualRecordInput{Name: "one.example.", Type: "TXT", Content: "\"v=spf1 -all\""}},
				{IndividualRecordInput: connector.IndividualRecordInput{Name: "one.example.", Type: "TXT", Content: "\"verify=1\""}},
			},
		},
	}

	inventory, err := readServerInventory(t.Context(), client, allDetails(t))
	if err != nil {
		t.Fatal(err)
	}
	want := &ZoneCounts{RecordsByType: map[string]int64{"NS": 2, "SOA": 1, "TXT": 2}}
	if len(inventory.Zones) != 1 || !reflect.DeepEqual(inventory.Zones[0].Counts, want) {
		t.Fatalf("expected only individual records, including published values: %+v", inventory)
	}
}

func TestReadServerInventoryRejectsDeletedZoneAndIsolatesMalformedZone(t *testing.T) {
	client := &inventoryClient{
		capabilities: connector.ServerCapabilities{RecordModel: connector.RecordModelRRsets},
		pages: []connector.Page[connector.ZoneMetadata]{{
			Items: []connector.ZoneMetadata{
				{ID: "deleted", Name: "deleted.example.", Kind: "Native"},
				{ID: "broken", Name: "broken.example.", Kind: "Native", DNSSECDeferred: true},
				{ID: "healthy", Name: "healthy.example.", Kind: "Native"},
			},
		}},
		zoneErrs: map[string]error{
			"deleted": connector.ErrNotFound,
			"broken":  connector.ErrMalformed,
		},
		zones: map[string]connector.Zone{
			"healthy": {
				RRsets: []connector.RRset{{Name: "healthy.example.", Type: "A", Records: []connector.Record{{Content: "192.0.2.1"}}}},
			},
		},
	}

	var conflict *InventoryConflict
	if _, err := readServerInventory(t.Context(), client, allDetails(t)); !errors.As(err, &conflict) || conflict.ID != "deleted" || conflict.CountsOnly {
		t.Fatalf("lost the disputed zone after a confirmed absence: %v", err)
	}
	client.page = 0
	client.pages[0].Items = client.pages[0].Items[1:]
	inventory, err := readServerInventory(t.Context(), client, allDetails(t))
	if err != nil {
		t.Fatalf("readServerInventory() error = %v", err)
	}
	if len(inventory.Zones) != 2 || inventory.Zones[0].DNSSEC != DNSSECUnavailable || inventory.Zones[0].Counts != nil ||
		inventory.Zones[1].ID != "healthy" || !reflect.DeepEqual(inventory.Zones[1].Counts, &ZoneCounts{RecordsByType: map[string]int64{"A": 1}, RRsetsByType: map[string]int64{"A": 1}}) {
		t.Fatalf("failed to isolate malformed zone: %+v", inventory.Zones)
	}

	// Endpoint loss during detail leaves the complete catalog intact.
	client.page = 0
	client.zoneErrs["broken"] = connector.ErrUnavailable
	partial, err := readServerInventory(t.Context(), client, allDetails(t))
	if err != nil || !partial.transportLost || len(partial.Zones) != 2 || partial.Zones[0].Counts != nil || partial.Zones[1].Counts != nil {
		t.Fatalf("detail loss discarded the catalog or retained counts: %+v, %v", partial, err)
	}
}

func TestInventoryIdentifiesChangedTransferAfterCheckpoint(t *testing.T) {
	listed := connector.ZoneMetadata{ID: "one", Name: "old.test.", Transfer: &connector.Transfer{Role: connector.RolePrimary}}
	client := &inventoryClient{
		pages: []connector.Page[connector.ZoneMetadata]{{Items: []connector.ZoneMetadata{listed}}},
		zones: map[string]connector.Zone{"one": {ID: "one", Name: "new.test.", Transfer: &connector.Transfer{Role: connector.RoleSecondary}}},
	}
	_, err := readServerInventory(t.Context(), client, allDetails(t))
	var conflict *InventoryConflict
	if !errors.As(err, &conflict) || conflict.ID != "one" || conflict.Name != "new.test." || conflict.CountsOnly {
		t.Fatalf("lost the changed transfer and competing apex: %v", err)
	}
}

func TestProjectZoneCountsMatchesSharedVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "zone_projection_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name              string                       `json:"name"`
		RecordModel       connector.RecordModel        `json:"record_model"`
		RRsets            []connector.RRset            `json:"rrsets"`
		Records           []connector.IndividualRecord `json:"records"`
		PublishedRRsets   []connector.PublishedRRset   `json:"published_rrsets"`
		WantRecordCount   int64                        `json:"want_record_count"`
		WantRRsetCount    *int64                       `json:"want_rrset_count"`
		WantRecordsByType map[string]int64             `json:"want_records_by_type"`
		WantRRsetsByType  map[string]int64             `json:"want_rrsets_by_type"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			got := ProjectZoneCounts(tc.RecordModel, tc.RRsets, tc.Records, tc.PublishedRRsets)
			if got.RecordCount() != tc.WantRecordCount {
				t.Fatalf("RecordCount = %d, want %d", got.RecordCount(), tc.WantRecordCount)
			}
			if (got.RRsetCount() == nil) != (tc.WantRRsetCount == nil) || (got.RRsetCount() != nil && *got.RRsetCount() != *tc.WantRRsetCount) {
				t.Fatalf("RRsetCount = %v, want %v", got.RRsetCount(), tc.WantRRsetCount)
			}
			if !maps.Equal(got.RecordsByType, tc.WantRecordsByType) {
				t.Fatalf("RecordsByType = %v, want %v", got.RecordsByType, tc.WantRecordsByType)
			}
			if !maps.Equal(got.RRsetsByType, tc.WantRRsetsByType) {
				t.Fatalf("RRsetsByType = %v, want %v", got.RRsetsByType, tc.WantRRsetsByType)
			}
		})
	}
}

type censusReader struct {
	inventorySource
}

func (censusReader) ListInventoryPage(_ context.Context, _ connector.PageInput) (connector.InventoryPage, error) {
	return connector.InventoryPage{RecordModel: connector.RecordModelIndividual, Page: connector.Page[connector.ZoneMetadata]{
		Items: []connector.ZoneMetadata{{ID: "complete"}, {ID: "broken"}, {ID: "missing"}},
	}}, nil
}

func (censusReader) GetZoneInventory(_ context.Context, id string) (connector.Zone, []connector.IndividualRecord, error) {
	zone := connector.Zone{ID: id, DNSSEC: new(true), PublishedRRsets: []connector.PublishedRRset{{Name: "example.", Type: "NS", Records: []string{"ns.example."}}}}
	if id == "broken" {
		return zone, nil, connector.ErrMalformed
	}
	if id == "missing" {
		return zone, nil, nil
	}
	return zone, []connector.IndividualRecord{{IndividualRecordInput: connector.IndividualRecordInput{Name: "EXAMPLE.", Type: "NS", Content: "ns.example."}}}, nil
}

func TestCensusUsesDetailSigningAndRejectsMissingRecordPages(t *testing.T) {
	inv, err := readServerInventory(t.Context(), censusReader{}, allDetails(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Zones) != 3 || inv.Zones[1].Counts == nil || inv.Zones[1].Counts.RecordCount() != 1 || inv.Zones[1].Counts.RecordsByType["NS"] != 1 || inv.Zones[1].Counts.RRsetsByType != nil {
		t.Fatalf("incomplete or overlapping records counted: %+v", inv)
	}
	for _, z := range inv.Zones {
		if z.DNSSEC != DNSSECSigned || (z.Counts != nil) != (z.ID == "complete") {
			t.Fatalf("zone: %+v", z)
		}
	}
}

func TestDeferredRecordsKeepSigningOnlyForTheListedVersion(t *testing.T) {
	for serial, signing := range map[int64]string{1: DNSSECSigned, 2: DNSSECDeferred} {
		client := &inventoryClient{
			capabilities: connector.ServerCapabilities{RecordModel: connector.RecordModelIndividual},
			pages: []connector.Page[connector.ZoneMetadata]{{Items: []connector.ZoneMetadata{
				{ID: "one", Serial: new(int64(1)), DNSSECDeferred: true},
			}}},
			zones:      map[string]connector.Zone{"one": {ID: "one", Serial: &serial, DNSSEC: new(true)}},
			recordErrs: map[string]error{"one": &providerlimit.Deferred{RetryAfter: time.Minute}},
		}
		var disputed string
		progress := allDetails(t)
		progress.SerialChanged = func(id string) error { disputed = id; return nil }
		inv, err := readServerInventory(t.Context(), client, progress)
		if err != nil || inv.RetryAfter != time.Minute || inv.Zones[0].Counts != nil || inv.Zones[0].DNSSEC != signing {
			t.Fatalf("deferred serial %d: %+v, %v", serial, inv, err)
		}
		if serial == 1 && disputed != "" || serial == 2 && disputed != "one" {
			t.Fatalf("deferred serial %d invalidated %q", serial, disputed)
		}
	}
}

func TestCatalogProgressWithoutDetailCapacity(t *testing.T) {
	client := &inventoryClient{zones: map[string]connector.Zone{}}
	for i := range 100 {
		page := connector.Page[connector.ZoneMetadata]{}
		for j := range maxZonePageSize {
			name := fmt.Sprintf("zone-%02d-%02d.example.", i, j)
			transfer := &connector.Transfer{Role: connector.RolePrimary}
			page.Items = append(page.Items, connector.ZoneMetadata{ID: name, Name: name, Transfer: transfer})
			client.zones[name] = connector.Zone{ID: name, Name: name, Transfer: transfer}
		}
		if i < 99 {
			page.NextCursor = fmt.Sprint(i + 1)
		}
		client.pages = append(client.pages, page)
	}
	result, err := readServerInventory(t.Context(), client, InventoryProgress{Checkpoint: func(list *ServerInventory) (context.Context, error) {
		list.DetailOrder = []int{1}
		if client.page != len(client.pages) || client.visits != 0 {
			t.Fatal("detail started before listing finished")
		}
		counts, cancel := context.WithCancel(t.Context())
		cancel()
		return counts, nil
	}})
	if err != nil || len(result.Zones) != 5000 || client.visits != 0 {
		t.Fatalf("catalog=%d details=%d, %v", len(result.Zones), client.visits, err)
	}
	for _, z := range result.Zones {
		if z.Transfer == nil || z.Counts != nil {
			t.Fatal("skipped count reported as measured or lost role")
		}
	}
	client.page = 0
	client.zoneErrs = map[string]error{"zone-00-01.example.": &providerlimit.Deferred{RetryAfter: time.Minute}}
	result, err = readServerInventory(t.Context(), client, allDetails(t))
	if err != nil || result.RetryAfter != time.Minute || client.visits != 2 || result.Zones[0].Counts == nil || result.Zones[1].Counts != nil {
		t.Fatalf("throttled detail: visits=%d delay=%s %v", client.visits, result.RetryAfter, err)
	}
	client.page, client.visits, client.zoneErrs = 0, 0, nil
	result, err = readServerInventory(t.Context(), client, allDetails(t))
	if err != nil || client.visits != 5000 || slices.ContainsFunc(result.Zones, func(z InventoryZone) bool { return z.Counts == nil }) {
		t.Fatalf("quiet recovery: visits=%d, %v", client.visits, err)
	}
}

func TestCatalogRejectsContradictoryOrUnfinishedListings(t *testing.T) {
	for _, last := range []connector.Page[connector.ZoneMetadata]{
		{Items: []connector.ZoneMetadata{{ID: "opaque", Name: "two.example."}}},
		{Items: []connector.ZoneMetadata{{ID: "opaque", Name: "one.example.", Transfer: &connector.Transfer{Role: connector.RoleSecondary}}}},
		{NextCursor: "more"},
	} {
		client := &inventoryClient{pages: []connector.Page[connector.ZoneMetadata]{
			{Items: []connector.ZoneMetadata{{ID: "opaque", Name: "one.example."}}, NextCursor: "more"}, last,
		}}
		_, err := readServerInventory(t.Context(), client, InventoryProgress{Checkpoint: func(*ServerInventory) (context.Context, error) {
			t.Fatal("counted an incomplete catalog")
			return t.Context(), nil
		}})
		if err == nil {
			t.Fatal("inconsistent listing published")
		}
	}
}

func TestInventoryKeepsCountingPastAChangedSerial(t *testing.T) {
	client := &inventoryClient{
		pages: []connector.Page[connector.ZoneMetadata]{{Items: []connector.ZoneMetadata{
			{ID: "blue", Serial: new(int64(1))}, {ID: "red", Serial: new(int64(1))},
		}}},
		zones: map[string]connector.Zone{
			"blue": {ID: "blue", Serial: new(int64(2))},
			"red":  {ID: "red", RRsets: []connector.RRset{{Type: "A", Records: []connector.Record{{Content: "192.0.2.1"}}}}},
		},
	}
	progress := allDetails(t)
	retired := 0
	progress.SerialChanged = func(id string) error {
		if id != "blue" || client.visits != 1 {
			t.Fatal("disputed sample still visible when the next detail read began")
		}
		retired++
		return nil
	}
	inv, err := readServerInventory(t.Context(), client, progress)
	if err != nil || retired != 1 {
		t.Fatalf("changed serial lost the pass: %+v %v", inv, err)
	}
	if client.visits != 2 || inv.Zones[0].Counts != nil || inv.Zones[1].ID != "red" || !reflect.DeepEqual(inv.Zones[1].Counts, &ZoneCounts{RecordsByType: map[string]int64{"A": 1}, RRsetsByType: map[string]int64{"A": 1}}) {
		t.Fatalf("unrelated detail not counted: %+v", inv)
	}

	client.page, client.visits = 0, 0
	client.zoneErrs = map[string]error{"red": connector.ErrNotFound}
	inv, err = readServerInventory(t.Context(), client, progress)
	var conflict *InventoryConflict
	if !errors.As(err, &conflict) || conflict.ID != "red" || retired != 2 {
		t.Fatalf("later removal lost a serial change: %+v %v", inv, err)
	}
}
