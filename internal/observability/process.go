package observability

import (
	"context"
	"math"
	"time"

	"github.com/prometheus/procfs"
	"go.opentelemetry.io/otel/metric"
)

// registerProcessMetrics reports the process.* semantic-convention metrics from
// /proc. Platforms without /proc, such as macOS development hosts, report none.
func registerProcessMetrics(meter metric.Meter) error {
	process, err := procfs.Self()
	if err != nil {
		return nil
	}
	if _, err := process.Stat(); err != nil {
		return nil
	}
	cpuTime, err := meter.Float64ObservableCounter("process.cpu.time",
		metric.WithUnit("s"), metric.WithDescription("Total CPU seconds used by the process."))
	if err != nil {
		return err
	}
	memoryUsage, err := meter.Int64ObservableUpDownCounter("process.memory.usage",
		metric.WithUnit("By"), metric.WithDescription("Physical memory in use by the process."))
	if err != nil {
		return err
	}
	memoryVirtual, err := meter.Int64ObservableUpDownCounter("process.memory.virtual",
		metric.WithUnit("By"), metric.WithDescription("Virtual memory committed by the process."))
	if err != nil {
		return err
	}
	fileDescriptors, err := meter.Int64ObservableUpDownCounter("process.unix.file_descriptor.count",
		metric.WithUnit("{file_descriptor}"), metric.WithDescription("Open file descriptors of the process."))
	if err != nil {
		return err
	}
	uptime, err := meter.Float64ObservableGauge("process.uptime",
		metric.WithUnit("s"), metric.WithDescription("Time since the process started."))
	if err != nil {
		return err
	}
	_, err = meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		if stat, err := process.Stat(); err == nil {
			observer.ObserveFloat64(cpuTime, stat.CPUTime())
			observer.ObserveInt64(memoryUsage, int64(stat.ResidentMemory()))
			if virtual := stat.VirtualMemory(); virtual <= math.MaxInt64 {
				observer.ObserveInt64(memoryVirtual, int64(virtual))
			}
			if started, err := stat.StartTime(); err == nil {
				observer.ObserveFloat64(uptime, time.Since(time.Unix(0, int64(started*float64(time.Second)))).Seconds())
			}
		}
		if count, err := process.FileDescriptorsLen(); err == nil {
			observer.ObserveInt64(fileDescriptors, int64(count))
		}
		return nil
	}, cpuTime, memoryUsage, memoryVirtual, fileDescriptors, uptime)
	return err
}
