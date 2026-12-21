package server

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/izenadns/izena-connector-interface/connector"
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

	inventory, err := readServerInventory(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	if !inventory.Incomplete || len(inventory.Zones) != 2 || len(inventory.Records) != 6 {
		t.Fatalf("inventory = %+v", inventory)
	}
	if inventory.Zones[0] != (InventoryZone{ID: "one", Name: "one.example.", Kind: "Native", DNSSEC: DNSSECSigned}) ||
		inventory.Zones[1] != (InventoryZone{ID: "two", Name: "two.example.", Kind: "Native", DNSSEC: DNSSECUnknown, RecordsIncomplete: true}) {
		t.Fatalf("zones = %+v", inventory.Zones)
	}
	wantRecords := []InventoryRecord{
		{ZoneID: "one", ZoneName: "one.example.", Model: "records", Type: "A", Count: 2},
		{ZoneID: "one", ZoneName: "one.example.", Model: "records", Type: "AAAA", Count: 1},
		{ZoneID: "one", ZoneName: "one.example.", Model: "rrsets", Type: "A", Count: 1},
		{ZoneID: "one", ZoneName: "one.example.", Model: "rrsets", Type: "AAAA", Count: 1},
		{ZoneID: "two", ZoneName: "two.example.", Model: "records", Type: "A", Count: 1},
		{ZoneID: "two", ZoneName: "two.example.", Model: "rrsets", Type: "A", Count: 1},
	}
	for index, want := range wantRecords {
		if inventory.Records[index] != want {
			t.Fatalf("records[%d] = %+v, want %+v (all = %+v)", index, inventory.Records[index], want, inventory.Records)
		}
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

	inventory, err := readServerInventory(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	want := []InventoryRecord{
		{ZoneID: "one", ZoneName: "one.example.", Model: "records", Type: "NS", Count: 2},
		{ZoneID: "one", ZoneName: "one.example.", Model: "records", Type: "SOA", Count: 1},
		{ZoneID: "one", ZoneName: "one.example.", Model: "records", Type: "TXT", Count: 2},
	}
	if inventory.Incomplete || len(inventory.Records) != len(want) {
		t.Fatalf("inventory = %+v, want %+v", inventory, want)
	}
	for i := range want {
		if inventory.Records[i] != want[i] {
			t.Fatalf("records[%d] = %+v, want %+v", i, inventory.Records[i], want[i])
		}
	}
}

func TestReadServerInventorySkipsDeletedZoneAndIsolatesMalformedZone(t *testing.T) {
	client := &inventoryClient{
		capabilities: connector.ServerCapabilities{RecordModel: connector.RecordModelRRsets},
		pages: []connector.Page[connector.ZoneMetadata]{{
			Items: []connector.ZoneMetadata{
				{ID: "deleted", Name: "deleted.example.", Kind: "Native"},
				{ID: "broken", Name: "broken.example.", Kind: "Native"},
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

	inventory, err := readServerInventory(context.Background(), client)
	if err != nil {
		t.Fatalf("readServerInventory() error = %v", err)
	}
	if !inventory.Incomplete || len(inventory.Zones) != 2 {
		t.Fatalf("inventory = %+v, want Incomplete=true and 2 surviving zones", inventory)
	}
	if inventory.Zones[0] != (InventoryZone{ID: "broken", Name: "broken.example.", Kind: "Native", DNSSEC: DNSSECUnknown, RecordsIncomplete: true}) ||
		inventory.Zones[1] != (InventoryZone{ID: "healthy", Name: "healthy.example.", Kind: "Native", DNSSEC: DNSSECUnknown, RecordsIncomplete: false}) {
		t.Fatalf("zones = %+v", inventory.Zones)
	}
	if len(inventory.Records) != 2 {
		t.Fatalf("records = %+v, want healthy zone A rrset+record counts", inventory.Records)
	}

	// Server-wide authentication or availability errors still abort immediately.
	client.page = 0
	client.zoneErrs["broken"] = connector.ErrUnavailable
	if _, err := readServerInventory(context.Background(), client); !errors.Is(err, connector.ErrUnavailable) {
		t.Fatalf("readServerInventory() error = %v, want ErrUnavailable", err)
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
			if got.RecordCount != tc.WantRecordCount {
				t.Fatalf("RecordCount = %d, want %d", got.RecordCount, tc.WantRecordCount)
			}
			if (got.RRsetCount == nil) != (tc.WantRRsetCount == nil) || (got.RRsetCount != nil && *got.RRsetCount != *tc.WantRRsetCount) {
				t.Fatalf("RRsetCount = %v, want %v", got.RRsetCount, tc.WantRRsetCount)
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
	inv, err := readServerInventory(t.Context(), censusReader{})
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Zones) != 3 || len(inv.Records) != 1 || inv.Records[0].ZoneID != "complete" || inv.Records[0].Count != 1 {
		t.Fatalf("incomplete or overlapping records counted: %+v", inv)
	}
	for _, z := range inv.Zones {
		if z.DNSSEC != DNSSECSigned || z.RecordsIncomplete != (z.ID != "complete") {
			t.Fatalf("zone: %+v", z)
		}
	}
}
