package census

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/izenadns/izena/internal/server"
)

var errInvalidCollector = errors.New("invalid platform census")

const (
	// DefaultInterval is how often a full census replaces the snapshot.
	DefaultInterval = 5 * time.Minute
	// AuditWindowDays is the number of UTC calendar days summarized for overview charts.
	AuditWindowDays = 20
	censusBatchSize = 128
	censusWorkers   = 4
)

// EnvironmentLister pages environments by primary key.
type EnvironmentLister interface {
	ListEnvironmentBatch(context.Context, uuid.UUID, int) ([]db.EnvironmentRecord, error)
}

// ServerLister pages DNS connections by primary key.
type ServerLister interface {
	ListServerBatch(context.Context, uuid.UUID, int) ([]db.ServerRecord, error)
}

// InventoryReader counts one connection's live DNS estate.
type InventoryReader interface {
	ReadServerInventory(context.Context, db.ServerRecord) (server.ServerInventory, error)
}

// AuditLister groups stored administrative events.
type AuditLister interface {
	CountAuditEvents(context.Context) ([]db.AuditEventCount, error)
	CountDailyAuditEvents(context.Context, time.Time) ([]db.DailyAuditEventCount, error)
}

// Option configures a Collector.
type Option func(*Collector) error

// WithAuditMetrics controls whether all-time audit event series are queried for
// OpenTelemetry metrics export. Overview charts read 20-day daily counts instead.
func WithAuditMetrics(enabled bool) Option {
	return func(c *Collector) error {
		c.auditMetrics = enabled
		return nil
	}
}

// Collector replaces an in-memory snapshot on a fixed interval. It runs in
// the Izena process, next to the connection health monitor.
type Collector struct {
	environments EnvironmentLister
	servers      ServerLister
	inventory    InventoryReader
	audit        AuditLister
	interval     time.Duration
	auditMetrics bool

	mu      sync.Mutex
	current *Snapshot
	cancel  context.CancelFunc
	done    chan struct{}
}

func New(environments EnvironmentLister, servers ServerLister, inventory InventoryReader, audit AuditLister, interval time.Duration, opts ...Option) (*Collector, error) {
	if environments == nil || servers == nil || inventory == nil || audit == nil || interval <= 0 {
		return nil, errInvalidCollector
	}
	collector := &Collector{
		environments: environments,
		servers:      servers,
		inventory:    inventory,
		audit:        audit,
		interval:     interval,
		auditMetrics: true,
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(collector); err != nil {
			return nil, err
		}
	}
	return collector, nil
}

// Snapshot returns the latest completed pass.
func (c *Collector) Snapshot() (Snapshot, bool) {
	if c == nil {
		return Snapshot{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil {
		return Snapshot{}, false
	}
	return *c.current, true
}

// Start launches the collector. The first pass runs immediately.
func (c *Collector) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.cancel != nil {
		c.mu.Unlock()
		return nil
	}
	monitorContext, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.cancel, c.done = cancel, done
	c.mu.Unlock()
	go c.run(monitorContext, done)
	return nil
}

// Close stops the collector and waits for the current pass to observe cancellation.
func (c *Collector) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	cancel, done := c.cancel, c.done
	c.mu.Unlock()
	if cancel == nil || done == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		c.mu.Lock()
		if c.done == done {
			c.cancel, c.done = nil, nil
		}
		c.mu.Unlock()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Collector) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		c.pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Collector) pass(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	started := time.Now()
	snapshot, ok := c.collect(ctx, started)
	if !ok {
		return
	}
	c.mu.Lock()
	c.current = &snapshot
	c.mu.Unlock()
}

func (c *Collector) collect(ctx context.Context, started time.Time) (Snapshot, bool) {
	environments, err := listBatches(ctx, uuid.Nil, func(ctx context.Context, after uuid.UUID) ([]db.EnvironmentRecord, error) {
		return c.environments.ListEnvironmentBatch(ctx, after, censusBatchSize)
	}, func(record db.EnvironmentRecord) uuid.UUID { return record.ID })
	if err != nil {
		logCensus("environment listing failed")
		return Snapshot{}, false
	}
	servers, err := listBatches(ctx, uuid.Nil, func(ctx context.Context, after uuid.UUID) ([]db.ServerRecord, error) {
		return c.servers.ListServerBatch(ctx, after, censusBatchSize)
	}, func(record db.ServerRecord) uuid.UUID { return record.ID })
	if err != nil {
		logCensus("server listing failed")
		return Snapshot{}, false
	}
	var audits []db.AuditEventCount
	var auditQueryFailed bool
	if c.auditMetrics {
		audits, err = c.audit.CountAuditEvents(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return Snapshot{}, false
			}
			logCensus("audit count failed")
			auditQueryFailed = true
		}
	}
	auditDays, err := c.audit.CountDailyAuditEvents(ctx, auditWindowStart(started))
	if err != nil {
		logCensus("daily audit count failed")
		return Snapshot{}, false
	}
	if ctx.Err() != nil {
		return Snapshot{}, false
	}
	snapshot := Snapshot{
		Environments: make([]Environment, 0, len(environments)),
		Servers:      make([]Server, 0, len(servers)),
	}
	names := make(map[uuid.UUID]string, len(environments))
	for _, environment := range environments {
		names[environment.ID] = environment.Name
		snapshot.Environments = append(snapshot.Environments, Environment{ID: environment.ID, Name: environment.Name})
	}
	for _, record := range servers {
		snapshot.Servers = append(snapshot.Servers, serverView(record, names))
	}
	if auditQueryFailed {
		c.mu.Lock()
		if c.current != nil {
			snapshot.Audit = slices.Clone(c.current.Audit)
		}
		c.mu.Unlock()
	} else if c.auditMetrics {
		snapshot.Audit = compactAuditCounts(audits, names)
	}
	c.readEstates(ctx, servers, &snapshot)
	if ctx.Err() != nil {
		return Snapshot{}, false
	}
	snapshot.AuditDays = compactAuditDays(auditDays, names, snapshot.Servers, snapshot.Zones)
	snapshot.Duration = time.Since(started)
	snapshot.CollectedAt = time.Now()
	return snapshot, true
}

type auditCountKey struct {
	environmentID   uuid.UUID
	environmentName string
	action          string
	resourceType    string
	status          string
}

func compactAuditCounts(audits []db.AuditEventCount, names map[uuid.UUID]string) []AuditCount {
	if len(audits) == 0 {
		return nil
	}
	merged := make(map[auditCountKey]int64, len(audits))
	for _, count := range audits {
		if count.Count <= 0 {
			continue
		}
		var envID uuid.UUID
		envName := "none"
		if count.EnvironmentID != nil && *count.EnvironmentID != uuid.Nil {
			if _, live := names[*count.EnvironmentID]; live {
				envID = *count.EnvironmentID
				envName = resourceName(names, envID)
			} else {
				envID = uuid.Nil
				envName = "unknown"
			}
		}
		key := auditCountKey{
			environmentID:   envID,
			environmentName: envName,
			action:          count.Action,
			resourceType:    count.ResourceType,
			status:          count.Status,
		}
		merged[key] += count.Count
	}
	out := make([]AuditCount, 0, len(merged))
	for key, total := range merged {
		out = append(out, AuditCount{
			EnvironmentID:   key.environmentID,
			EnvironmentName: key.environmentName,
			Action:          key.action,
			ResourceType:    key.resourceType,
			Status:          key.status,
			Count:           total,
		})
	}
	slices.SortFunc(out, func(a, b AuditCount) int {
		return cmp.Or(
			cmp.Compare(a.EnvironmentID.String(), b.EnvironmentID.String()),
			cmp.Compare(a.EnvironmentName, b.EnvironmentName),
			cmp.Compare(a.Action, b.Action),
			cmp.Compare(a.ResourceType, b.ResourceType),
			cmp.Compare(a.Status, b.Status),
		)
	})
	return out
}

func (c *Collector) readEstates(ctx context.Context, records []db.ServerRecord, snapshot *Snapshot) {
	jobs := make(chan int)
	var group sync.WaitGroup
	var mu sync.Mutex
	bgCtx := requestcontext.WithBackgroundWork(ctx)
	workers := min(censusWorkers, len(records))
	for range workers {
		group.Go(func() {
			for index := range jobs {
				record := records[index]
				inventory, err := c.inventory.ReadServerInventory(bgCtx, record)
				if err != nil || ctx.Err() != nil {
					if err != nil && ctx.Err() == nil {
						logCensus("server inventory failed")
						mu.Lock()
						snapshot.Servers[index].Incomplete = true
						mu.Unlock()
					}
					continue
				}
				mu.Lock()
				snapshot.Servers[index].ZonesRead = true
				snapshot.Servers[index].RecordModel = inventory.RecordModel
				snapshot.Servers[index].Incomplete = inventory.Incomplete
				server := snapshot.Servers[index]
				for _, zone := range inventory.Zones {
					snapshot.Zones = append(snapshot.Zones, Zone{
						EnvironmentID: server.EnvironmentID, EnvironmentName: server.EnvironmentName,
						ServerID: server.ID, ServerName: server.Name, Provider: server.Provider,
						ZoneID: zone.ID, ZoneName: zone.Name, Kind: zone.Kind, DNSSEC: zone.DNSSEC,
						RecordsIncomplete: zone.RecordsIncomplete,
					})
				}
				for _, recordCount := range inventory.Records {
					snapshot.Records = append(snapshot.Records, RecordCount{
						EnvironmentID: server.EnvironmentID, EnvironmentName: server.EnvironmentName,
						ServerID: server.ID, ServerName: server.Name, Provider: server.Provider,
						ZoneID: recordCount.ZoneID, ZoneName: recordCount.ZoneName,
						Model: recordCount.Model, Type: recordCount.Type, Count: recordCount.Count,
					})
				}
				mu.Unlock()
			}
		})
	}
	for index := range records {
		if snapshot.Servers[index].TestStatus == "failed" {
			continue
		}
		select {
		case <-ctx.Done():
			close(jobs)
			group.Wait()
			return
		case jobs <- index:
		}
	}
	close(jobs)
	group.Wait()
}

func resourceName(names map[uuid.UUID]string, id uuid.UUID) string {
	if id == uuid.Nil {
		return "none"
	}
	if name := strings.TrimSpace(names[id]); name != "" {
		return name
	}
	return "unknown"
}

func auditWindowStart(now time.Time) time.Time {
	return now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -AuditWindowDays)
}

func serverView(record db.ServerRecord, names map[uuid.UUID]string) Server {
	status := "untested"
	if record.LastTestStatus != nil {
		switch *record.LastTestStatus {
		case "passed", "failed":
			status = *record.LastTestStatus
		default:
			status = "unknown"
		}
	}
	daemon := "unknown"
	if record.DiscoveredDaemonType != nil && *record.DiscoveredDaemonType != "" {
		daemon = *record.DiscoveredDaemonType
	}
	var code string
	if record.LastTestCode != nil {
		code = sanitizeTestCode(*record.LastTestCode)
	}
	return Server{
		ID: record.ID, EnvironmentID: record.EnvironmentID, EnvironmentName: resourceName(names, record.EnvironmentID),
		Name: record.Name, Provider: record.ProviderID, DaemonType: daemon, TestStatus: status,
		TestCode: code,
	}
}

func sanitizeTestCode(raw string) string {
	trimmed := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if utf8.RuneCountInString(trimmed) <= 100 {
		return trimmed
	}
	runes := []rune(trimmed)
	return string(runes[:100])
}

type auditDayKey struct {
	environmentID uuid.UUID
	serverID      uuid.UUID
	zoneID        string
	resourceType  string
	day           string
	status        string
}

type serverZonePair struct {
	serverID uuid.UUID
	zoneID   string
}

func compactAuditDays(counts []db.DailyAuditEventCount, names map[uuid.UUID]string, servers []Server, zones []Zone) []AuditDayCount {
	if len(counts) == 0 {
		return []AuditDayCount{}
	}
	liveServerEnv := make(map[uuid.UUID]uuid.UUID, len(servers))
	zonesReadServers := make(map[uuid.UUID]bool, len(servers))
	for _, srv := range servers {
		liveServerEnv[srv.ID] = srv.EnvironmentID
		zonesReadServers[srv.ID] = srv.ZonesRead
	}
	liveZones := make(map[serverZonePair]struct{}, len(zones))
	for _, z := range zones {
		liveZones[serverZonePair{serverID: z.ServerID, zoneID: z.ZoneID}] = struct{}{}
	}

	merged := make(map[auditDayKey]int64, len(counts))
	for _, count := range counts {
		if count.EnvironmentID == nil || *count.EnvironmentID == uuid.Nil || count.Count <= 0 {
			continue
		}
		envID := *count.EnvironmentID
		if _, live := names[envID]; !live {
			continue
		}
		var serverID uuid.UUID
		if count.ServerID != nil {
			serverID = *count.ServerID
		}
		var zoneID string
		if count.ZoneID != nil {
			zoneID = *count.ZoneID
		}
		switch {
		case serverID == uuid.Nil:
			zoneID = ""
		case liveServerEnv[serverID] != envID:
			serverID = uuid.Nil
			zoneID = ""
		case zoneID != "" && zonesReadServers[serverID]:
			if _, ok := liveZones[serverZonePair{serverID: serverID, zoneID: zoneID}]; !ok {
				zoneID = ""
			}
		}
		key := auditDayKey{
			environmentID: envID,
			serverID:      serverID,
			zoneID:        zoneID,
			resourceType:  count.ResourceType,
			day:           count.Day,
			status:        count.Status,
		}
		merged[key] += count.Count
	}

	out := make([]AuditDayCount, 0, len(merged))
	for key, total := range merged {
		out = append(out, AuditDayCount{
			EnvironmentID:   key.environmentID,
			EnvironmentName: resourceName(names, key.environmentID),
			ServerID:        key.serverID,
			ZoneID:          key.zoneID,
			ResourceType:    key.resourceType,
			Day:             key.day,
			Status:          key.status,
			Count:           total,
		})
	}
	slices.SortFunc(out, func(a, b AuditDayCount) int {
		return cmp.Or(
			cmp.Compare(a.EnvironmentID.String(), b.EnvironmentID.String()),
			cmp.Compare(a.ServerID.String(), b.ServerID.String()),
			cmp.Compare(a.ZoneID, b.ZoneID),
			cmp.Compare(a.ResourceType, b.ResourceType),
			cmp.Compare(a.Day, b.Day),
			cmp.Compare(a.Status, b.Status),
		)
	})
	return out
}

func listBatches[T any](ctx context.Context, after uuid.UUID, list func(context.Context, uuid.UUID) ([]T, error), id func(T) uuid.UUID) ([]T, error) {
	var all []T
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		batch, err := list(ctx, after)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < censusBatchSize {
			return all, nil
		}
		after = id(batch[len(batch)-1])
	}
}

func logCensus(message string) {
	slog.Default().Warn(message)
}
