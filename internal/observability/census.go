package observability

import (
	"context"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/izenadns/izena/internal/census"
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

type gaugeSet struct {
	instruments []metric.Observable
	observe     func(metric.Observer, census.Snapshot)
}

func registerCensusMetrics(meter metric.Meter, source CensusSource) error {
	var gauges []gaugeSet
	var instruments []metric.Observable
	for _, register := range censusMeters {
		set, err := register(meter)
		if err != nil {
			return err
		}
		gauges = append(gauges, set)
		instruments = append(instruments, set.instruments...)
	}
	// Observe one immutable snapshot across all instruments, including at handover.
	_, err := meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		snapshot, ok := source.Snapshot()
		if ok {
			for _, set := range gauges {
				set.observe(observer, snapshot)
			}
		}
		return nil
	}, instruments...)
	return err
}

func environmentGauges(meter metric.Meter) (gaugeSet, error) {
	environmentInfo, err := meter.Int64ObservableGauge("izena.environment.info",
		metric.WithDescription("Administered environments. Each series is one environment."))
	if err != nil {
		return gaugeSet{}, err
	}
	auditEvents, err := meter.Int64ObservableGauge("izena.audit.events",
		metric.WithUnit("{event}"), metric.WithDescription("Stored audit events grouped by action and status."))
	if err != nil {
		return gaugeSet{}, err
	}
	epoch, err := meter.Int64ObservableGauge("izena.census.publisher.epoch",
		metric.WithDescription("Current installation metric publisher epoch."))
	if err != nil {
		return gaugeSet{}, err
	}
	observed, err := meter.Int64ObservableGauge("izena.census.observed",
		metric.WithUnit("s"), metric.WithDescription("Unix timestamp of the shared inventory view."))
	if err != nil {
		return gaugeSet{}, err
	}
	auditObserved, err := meter.Int64ObservableGauge("izena.census.audit.observed",
		metric.WithUnit("s"), metric.WithDescription("Unix timestamp of the audit counts."))
	if err != nil {
		return gaugeSet{}, err
	}
	return gaugeSet{
		instruments: []metric.Observable{environmentInfo, auditEvents, epoch, observed, auditObserved},
		observe: func(observer metric.Observer, snapshot census.Snapshot) {
			for _, environment := range snapshot.Environments {
				observer.ObserveInt64(environmentInfo, 1, metric.WithAttributes(
					attribute.String("environment_id", environment.ID.String()),
					attribute.String("environment_name", environment.Name),
				))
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
		},
	}, nil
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
