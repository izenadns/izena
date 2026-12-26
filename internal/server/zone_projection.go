package server

import (
	"strings"

	"github.com/izenadns/izena-connector-interface/connector"
)

// ZoneCounts summarizes projected DNS records and RRsets for one zone after
// deduplicating connector-published values against stored entries.
type ZoneCounts struct {
	RecordsByType map[string]int64
	RRsetsByType  map[string]int64 // nil for individual records; empty for a measured zero.
}

func total(byType map[string]int64) int64 {
	var count int64
	for _, n := range byType {
		count += n
	}
	return count
}

func (z ZoneCounts) RecordCount() int64 { return total(z.RecordsByType) }

func (z ZoneCounts) RRsetCount() *int64 {
	if z.RRsetsByType == nil {
		return nil
	}
	return new(total(z.RRsetsByType))
}

type projectedRecordIdentity struct {
	name    string
	typ     string
	content string
}

func makeProjectedRecordIdentity(name, typ, content string) projectedRecordIdentity {
	return projectedRecordIdentity{
		name:    strings.ToLower(name),
		typ:     strings.ToUpper(typ),
		content: content,
	}
}

// ProjectZoneCounts applies the canonical zone record projection shared across
// census inventory, OpenTelemetry gauges, zone detail responses, server zone
// tables, and the DNS workbench. Stored entries are counted first; unseen
// values from published_rrsets (such as SOA, NS, or synthesized DNSKEY) are
// appended once per (lowercase owner, uppercase type, exact content) tuple.
func ProjectZoneCounts(
	model connector.RecordModel,
	rrsets []connector.RRset,
	records []connector.IndividualRecord,
	published []connector.PublishedRRset,
) *ZoneCounts {
	seen := make(map[projectedRecordIdentity]struct{})
	recordsByType := make(map[string]int64)
	var rrsetsByType map[string]int64

	if model == connector.RecordModelIndividual {
		for _, rec := range records {
			seen[makeProjectedRecordIdentity(rec.Name, rec.Type, rec.Content)] = struct{}{}
			typ := inventoryRecordType(rec.Type)
			recordsByType[typ]++
		}
	} else {
		rrsetsByType = make(map[string]int64)
		for _, rrset := range rrsets {
			typ := inventoryRecordType(rrset.Type)
			rrsetsByType[typ]++
			for _, rec := range rrset.Records {
				seen[makeProjectedRecordIdentity(rrset.Name, rrset.Type, rec.Content)] = struct{}{}
				recordsByType[typ]++
			}
		}
	}

	for _, pub := range published {
		var unseen int64
		for _, content := range pub.Records {
			id := makeProjectedRecordIdentity(pub.Name, pub.Type, content)
			if _, exists := seen[id]; exists {
				continue
			}
			seen[id] = struct{}{}
			unseen++
		}
		if unseen == 0 {
			continue
		}
		typ := inventoryRecordType(pub.Type)
		recordsByType[typ] += unseen
		if model != connector.RecordModelIndividual {
			rrsetsByType[typ]++
		}
	}

	return &ZoneCounts{RecordsByType: recordsByType, RRsetsByType: rrsetsByType}
}

func inventoryRecordType(value string) string {
	label := inventoryLabel(value)
	if label == "unknown" {
		return label
	}
	return strings.ToUpper(label)
}
