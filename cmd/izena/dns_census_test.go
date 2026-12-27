package main

import (
	"testing"

	"github.com/izenadns/izena/internal/census"
)

func TestCensusResponseOmitsUnsupportedModels(t *testing.T) {
	mapped := dnsCensus(census.InventorySummary{
		Servers: []census.ServerSummary{{Server: census.Server{TestStatus: "bogus", RecordModel: "unexpected"}}},
		Records: census.RecordSummary{Models: []string{"rrsets", "unexpected", "records"}},
	}, func(id string) string { return id })
	if mapped.Servers[0].TestStatus != "unknown" || mapped.Servers[0].RecordModel != nil {
		t.Fatalf("unexpected server mapping: %+v", mapped.Servers[0])
	}
	if len(mapped.Records.Models) != 2 || mapped.Records.Models[0] != "rrsets" || mapped.Records.Models[1] != "records" {
		t.Fatalf("unexpected models: %+v", mapped.Records.Models)
	}
}
