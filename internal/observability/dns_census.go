package observability

import (
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/izenadns/izena/internal/census"
)

func dnsGauges(meter metric.Meter) (gaugeSet, error) {
	serverInfo, err := meter.Int64ObservableGauge("izena.server.info",
		metric.WithDescription("Configured DNS connections. Each series is one server."))
	if err != nil {
		return gaugeSet{}, err
	}
	serverReachable, err := meter.Int64ObservableGauge("izena.server.reachable",
		metric.WithDescription("Last connection test. 1 when it passed, 0 otherwise."))
	if err != nil {
		return gaugeSet{}, err
	}
	// Record and audit levels are gauges whose names avoid count, sum, total,
	// and bucket. Prometheus treats those suffixes as counters, and Grafana
	// then graphs the rate. A steady census level has a rate of zero.
	zoneInfo, err := meter.Int64ObservableGauge("izena.zone.info",
		metric.WithDescription("Administered zones. Each series is one zone."))
	if err != nil {
		return gaugeSet{}, err
	}
	recordCount, err := meter.Int64ObservableGauge("izena.records",
		metric.WithUnit("{record}"), metric.WithDescription("DNS records or RRsets in one zone, grouped by model and type."))
	if err != nil {
		return gaugeSet{}, err
	}
	serverCollected, err := meter.Int64ObservableGauge("izena.server.collected",
		metric.WithDescription("Zones and records for one server. 1 when the census read them completely, 0 otherwise."))
	if err != nil {
		return gaugeSet{}, err
	}
	logicalCoverage, err := meter.Int64ObservableGauge("izena.zone.coverage", metric.WithDescription("1 when all authorized zone catalogs and logical groupings are complete."))
	if err != nil {
		return gaugeSet{}, err
	}
	serverObserved, err := meter.Int64ObservableGauge("izena.server.observed",
		metric.WithUnit("s"), metric.WithDescription("Unix timestamp of the latest eligible inventory read."))
	if err != nil {
		return gaugeSet{}, err
	}
	return gaugeSet{
		instruments: []metric.Observable{serverInfo, serverReachable, serverCollected, zoneInfo, recordCount, serverObserved, logicalCoverage},
		observe: func(observer metric.Observer, snapshot census.Snapshot) {
			coverage := int64(1)
			if snapshot.LogicalIncomplete {
				coverage = 0
			}
			observer.ObserveInt64(logicalCoverage, coverage)
			for _, item := range snapshot.Servers {
				observer.ObserveInt64(serverInfo, 1, metric.WithAttributes(serverAttributes(item)...))
				observer.ObserveInt64(serverReachable, reachableValue(item.TestStatus), metric.WithAttributes(serverIdentity(item)...))
				observer.ObserveInt64(serverCollected, collectedValue(item), metric.WithAttributes(serverIdentity(item)...))
				if !item.ObservedAt.IsZero() {
					observer.ObserveInt64(serverObserved, item.ObservedAt.Unix(), metric.WithAttributes(serverIdentity(item)...))
				}
			}
			for _, zone := range snapshot.Zones {
				labels := append(zoneIdentity(zone), attribute.String("provider", zone.Provider))
				observer.ObserveInt64(zoneInfo, 1, metric.WithAttributes(append(labels,
					attribute.String("kind", zone.Kind),
					attribute.String("dnssec", zone.DNSSEC),
				)...))
				if zone.Counts != nil {
					observe := func(model string, counts map[string]int64) {
						for typ, count := range counts {
							observer.ObserveInt64(recordCount, count, metric.WithAttributes(append(labels,
								attribute.String("model", model), attribute.String("type", typ),
							)...))
						}
					}
					observe("records", zone.Counts.RecordsByType)
					observe("rrsets", zone.Counts.RRsetsByType)
				}
			}
		},
	}, nil
}

func serverIdentity(item census.Server) []attribute.KeyValue {
	return []attribute.KeyValue{
		attribute.String("environment_id", item.EnvironmentID.String()),
		attribute.String("environment_name", item.EnvironmentName),
		attribute.String("server_id", item.ID.String()),
		attribute.String("server_name", item.Name),
	}
}

func serverAttributes(item census.Server) []attribute.KeyValue {
	return append(serverIdentity(item),
		attribute.String("provider", item.Provider),
		attribute.String("test_status", item.TestStatus),
		attribute.String("daemon_type", item.DaemonType),
	)
}

func reachableValue(status string) int64 {
	if status == "passed" {
		return 1
	}
	return 0
}

func collectedValue(item census.Server) int64 {
	if item.ZonesRead && !item.Incomplete {
		return 1
	}
	return 0
}

func zoneIdentity(zone census.Zone) []attribute.KeyValue {
	return append(serverIdentity(census.Server{
		ID: zone.ServerID, Name: zone.ServerName,
		EnvironmentID: zone.EnvironmentID, EnvironmentName: zone.EnvironmentName,
	}),
		attribute.String("zone_id", zone.ZoneID),
		attribute.String("zone_name", zone.ZoneName),
	)
}
