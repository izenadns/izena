package observability

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
)

func (m *Metrics) registerDNSProvider(meter metric.Meter) error {
	var err error
	m.dnsProviderDuration, err = meter.Float64Histogram("izena.dns_provider.request.duration",
		metric.WithUnit("s"), metric.WithDescription("Duration of requests from DNS connectors to their providers."),
		metric.WithExplicitBucketBoundaries(requestDurationBuckets...))
	return err
}

// ObserveDNSProvider records one provider request. The status is zero when no
// response arrived, and errorType names the failure, or is empty on success.
func (m *Metrics) ObserveDNSProvider(ctx context.Context, provider, operation string, status int, errorType string, duration time.Duration) {
	if m == nil {
		return
	}
	attributes := []attribute.KeyValue{
		attribute.String("izena.dns_provider.id", boundedLabel(provider, 100, "unknown")),
		attribute.String("izena.dns_provider.operation", boundedLabel(operation, 64, "unknown")),
	}
	if status > 0 {
		attributes = append(attributes, semconv.HTTPResponseStatusCode(status))
	}
	if errorType != "" {
		attributes = append(attributes, semconv.ErrorTypeKey.String(boundedLabel(errorType, 64, semconv.ErrorTypeOther.Value.AsString())))
	}
	m.dnsProviderDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(attributes...))
}
