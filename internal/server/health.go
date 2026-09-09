package server

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

const DefaultHealthCheckInterval = time.Minute

const healthBatchSize = 128

type healthMonitorSettings struct {
	Concurrency        int
	ProbeTimeout       time.Duration
	SweepTimeout       time.Duration
	PersistenceTimeout time.Duration
}

var ErrInvalidHealthMonitor = errors.New("invalid PowerDNS server health monitor")

// ServerLister is the internal persistence boundary used by the diagnostics
// monitor. Environment-scoped HTTP listing remains owned by Store.List.
type ServerLister interface {
	ListPDNSServerHealthBatch(context.Context, uuid.UUID, int) ([]db.PDNSServerRecord, error)
}

// HealthMonitor periodically probes every configured server and persists only
// the latest connection diagnostics. It does not own DNS state and does not
// participate in request authorization or readiness decisions.
type HealthMonitor struct {
	service  *Service
	lister   ServerLister
	interval time.Duration
	options  healthMonitorSettings
	cursor   uuid.UUID // owned by the single monitor loop; last completed prefix ID

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func NewHealthMonitor(service *Service, lister ServerLister, interval time.Duration) (*HealthMonitor, error) {
	if service == nil || lister == nil || interval <= 0 {
		return nil, ErrInvalidHealthMonitor
	}
	probeTimeout := service.clientTimeout
	if probeTimeout <= 0 {
		probeTimeout = 10 * time.Second
	}
	settings := healthMonitorSettings{Concurrency: 8, ProbeTimeout: probeTimeout, PersistenceTimeout: 2 * time.Second}
	settings.SweepTimeout = max(30*time.Second, settings.ProbeTimeout+settings.PersistenceTimeout+time.Second)
	return &HealthMonitor{service: service, lister: lister, interval: interval, options: settings}, nil
}

// Start launches the monitor. The first pass runs immediately, then repeats
// at the configured interval. A second Start call is harmless.
func (m *HealthMonitor) Start(ctx context.Context) error {
	m.mu.Lock()
	if m.cancel != nil {
		m.mu.Unlock()
		return nil
	}
	monitorContext, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	m.cancel, m.done = cancel, done
	m.mu.Unlock()

	go m.run(monitorContext, done)
	return nil
}

// Close stops the monitor and waits for an in-flight probe to observe the
// cancellation. It is safe to call when Start was never called.
func (m *HealthMonitor) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	cancel, done := m.cancel, m.done
	m.mu.Unlock()
	if cancel == nil || done == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		m.mu.Lock()
		if m.done == done {
			m.cancel, m.done = nil, nil
		}
		m.mu.Unlock()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *HealthMonitor) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		more := m.checkOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if more {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *HealthMonitor) checkOnce(ctx context.Context) bool {
	sweepContext, cancel := context.WithTimeout(ctx, m.options.SweepTimeout)
	defer cancel()
	servers, err := m.lister.ListPDNSServerHealthBatch(sweepContext, m.cursor, healthBatchSize)
	if err != nil {
		if ctx.Err() == nil {
			slog.Default().Warn("PowerDNS health check listing failed")
		}
		return false
	}
	next := m.probeChunk(ctx, sweepContext, servers)
	if next > 0 {
		m.cursor = servers[next-1].ID
	}
	if next < len(servers) {
		return true
	}
	if len(servers) == healthBatchSize {
		return true
	}
	m.cursor = uuid.Nil
	return false
}
