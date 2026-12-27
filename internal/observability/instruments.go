package observability

import "go.opentelemetry.io/otel/metric"

type requestMetrics struct {
	httpDuration metric.Float64Histogram

	dnsProviderDuration metric.Float64Histogram
}

var requestMeters = []func(*Metrics, metric.Meter) error{
	(*Metrics).registerHTTP,
	(*Metrics).registerDNSProvider,
}

var censusMeters = []func(metric.Meter) (gaugeSet, error){
	environmentGauges,
	dnsGauges,
}
