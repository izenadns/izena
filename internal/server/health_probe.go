package server

import (
	"context"
	"log/slog"
	"sync"

	"github.com/izenadns/izena/internal/db"
)

type healthJob struct {
	index  int
	server db.PDNSServerRecord
}
type healthResult struct {
	index     int
	completed bool
}

// Results are drained while issuing work and after cancellation. There are
// only concurrency workers and a concurrency-sized result channel, not one
// goroutine or queued task per configured server.
func (m *HealthMonitor) probeChunk(ctx, sweepContext context.Context, servers []db.PDNSServerRecord) int {
	workers := min(m.options.Concurrency, len(servers))
	jobs, results := make(chan healthJob), make(chan healthResult, workers)
	var group sync.WaitGroup
	for range workers {
		group.Go(func() {
			for job := range jobs {
				results <- healthResult{index: job.index, completed: m.probeOne(ctx, sweepContext, job.server)}
			}
		})
	}
	go func() { group.Wait(); close(results) }()
	next, firstUnfinished := 0, len(servers)
	collect := func(result healthResult) {
		if !result.completed && result.index < firstUnfinished {
			firstUnfinished = result.index
		}
	}
issuing:
	for next < len(servers) && sweepContext.Err() == nil {
		select {
		case jobs <- healthJob{index: next, server: servers[next]}:
			next++
		case result := <-results:
			collect(result)
		case <-sweepContext.Done():
			break issuing
		}
	}
	close(jobs)
	for result := range results {
		collect(result)
	}
	return min(next, firstUnfinished)
}

func (m *HealthMonitor) probeOne(ctx, sweepContext context.Context, record db.PDNSServerRecord) bool {
	if sweepContext.Err() != nil {
		return false
	}
	apiKey, err := m.service.decryptAPIKey(record)
	var result TestResult
	if err != nil {
		result = TestResult{Status: "failed", Code: stringPointer("invalid_server")}
	} else {
		probeContext, cancel := context.WithTimeout(sweepContext, m.options.ProbeTimeout)
		result = m.service.probeRecord(probeContext, record, apiKey)
		cancel()
	}
	// A sweep deadline did not give this probe its full chance. Do not mark a
	// healthy server failed just because admission/probing was interrupted.
	if sweepContext.Err() != nil {
		return false
	}
	persistContext, cancel := context.WithTimeout(ctx, m.options.PersistenceTimeout)
	defer cancel()
	if _, err := m.service.persistTestResultAt(persistContext, record, result, false); err != nil && ctx.Err() == nil {
		slog.Default().Warn("PowerDNS health check persistence failed", "server_id", record.ID)
	}
	return true
}
