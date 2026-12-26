package observability

import (
	"context"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/census"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// CensusSource is the platform snapshot metrics export reads.
type CensusSource interface {
	Snapshot() (census.Snapshot, bool)
}

// RegisterCensus exports installation gauges only on the current publisher.
func (t *Telemetry) RegisterCensus(source CensusSource) error {
	if t == nil || t.meter == nil || source == nil {
		return nil
	}
	return registerCensusMetrics(t.meter, source)
}

func registerCensusMetrics(meter metric.Meter, source CensusSource) error {
	environmentInfo, err := meter.Int64ObservableGauge("izena.environment.info",
		metric.WithDescription("Administered environments. Each series is one environment."))
	if err != nil {
		return err
	}
	serverInfo, err := meter.Int64ObservableGauge("izena.server.info",
		metric.WithDescription("Configured DNS connections. Each series is one server."))
	if err != nil {
		return err
	}
	serverReachable, err := meter.Int64ObservableGauge("izena.server.reachable",
		metric.WithDescription("Last connection test. 1 when it passed, 0 otherwise."))
	if err != nil {
		return err
	}
	// Record and audit levels are gauges whose names avoid count, sum, total,
	// and bucket. Prometheus treats those suffixes as counters, and Grafana
	// then graphs the rate. A steady census level has a rate of zero.
	zoneInfo, err := meter.Int64ObservableGauge("izena.zone.info",
		metric.WithDescription("Administered zones. Each series is one zone."))
	if err != nil {
		return err
	}
	recordCount, err := meter.Int64ObservableGauge("izena.records",
		metric.WithUnit("{record}"), metric.WithDescription("DNS records or RRsets in one zone, grouped by model and type."))
	if err != nil {
		return err
	}
	serverCollected, err := meter.Int64ObservableGauge("izena.server.collected",
		metric.WithDescription("Zones and records for one server. 1 when the census read them completely, 0 otherwise."))
	if err != nil {
		return err
	}
	auditEvents, err := meter.Int64ObservableGauge("izena.audit.events",
		metric.WithUnit("{event}"), metric.WithDescription("Stored audit events grouped by action and status."))
	if err != nil {
		return err
	}
	epoch, err := meter.Int64ObservableGauge("izena.census.publisher.epoch",
		metric.WithDescription("Current installation metric publisher epoch."))
	if err != nil {
		return err
	}
	observed, err := meter.Int64ObservableGauge("izena.census.observed",
		metric.WithUnit("s"), metric.WithDescription("Unix timestamp of the shared inventory view."))
	if err != nil {
		return err
	}
	auditObserved, err := meter.Int64ObservableGauge("izena.census.audit.observed",
		metric.WithUnit("s"), metric.WithDescription("Unix timestamp of the audit counts."))
	if err != nil {
		return err
	}
	logicalCoverage, err := meter.Int64ObservableGauge("izena.zone.coverage", metric.WithDescription("1 when all authorized zone catalogs and logical groupings are complete."))
	if err != nil {
		return err
	}
	serverObserved, err := meter.Int64ObservableGauge("izena.server.observed",
		metric.WithUnit("s"), metric.WithDescription("Unix timestamp of the latest eligible inventory read."))
	if err != nil {
		return err
	}
	_, err = meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		snapshot, ok := source.Snapshot()
		if !ok {
			return nil
		}
		coverage := int64(1)
		if snapshot.LogicalIncomplete {
			coverage = 0
		}
		observer.ObserveInt64(logicalCoverage, coverage)
		for _, environment := range snapshot.Environments {
			observer.ObserveInt64(environmentInfo, 1, metric.WithAttributes(
				attribute.String("environment_id", environment.ID.String()),
				attribute.String("environment_name", environment.Name),
			))
		}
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
		for _, event := range snapshot.Audit {
			observer.ObserveInt64(auditEvents, event.Count, metric.WithAttributes(
				attribute.String("environment_id", auditEnvironment(event)),
				attribute.String("environment_name", event.EnvironmentName),
				attribute.String("action", event.Action),
				attribute.String("resource_type", event.ResourceType),
				attribute.String("status", event.Status),
			))
		}
		observer.ObserveInt64(epoch, snapshot.PublisherEpoch)
		observer.ObserveInt64(observed, snapshot.AsOf.Unix())
		if !snapshot.AuditAsOf.IsZero() {
			observer.ObserveInt64(auditObserved, snapshot.AuditAsOf.Unix())
		}
		return nil
	}, environmentInfo, serverInfo, serverReachable, serverCollected, zoneInfo, recordCount, auditEvents, epoch, observed, auditObserved, serverObserved, logicalCoverage)
	return err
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

func auditEnvironment(event census.AuditCount) string {
	if event.EnvironmentID == uuid.Nil {
		if event.EnvironmentName == "unknown" {
			return "deleted"
		}
		return "none"
	}
	return event.EnvironmentID.String()
}
