package census

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
	"golang.org/x/sync/singleflight"
)

// A publication is immutable. A scope, registration, listener or withdrawal
// is never cached with it.
type publication struct {
	binding, nonce string
	version        uint8
	data           reportData
}

type publications map[uuid.UUID]publication

func (p publications) nonces() [][]byte {
	known := make([][]byte, 0, len(p))
	for _, entry := range p {
		known = append(known, []byte(entry.nonce))
	}
	return known
}

func (r *Reports) decodePublications(ctx context.Context, rows []db.ObservedServer, known publications, cutoff int64) publications {
	decoded := make(publications, len(rows))
	for i := range rows {
		row := &rows[i]
		if row.JobID <= 0 || row.CompletedAt <= cutoff {
			continue
		}
		binding := string(reportBinding(row.ServerReport, row.ConfigurationUpdatedAt))
		if entry, ok := known[row.ID]; ok && entry.binding == binding && entry.version == row.Version && entry.nonce == string(row.Nonce) {
			decoded[row.ID] = entry
			continue
		}
		if len(row.Ciphertext) == 0 && known != nil {
			continue // The binding changed on a payload omitted by SQL.
		}
		data, err := r.open(row.ServerReport, row.ConfigurationUpdatedAt)
		if err != nil {
			slog.Default().Warn("unreadable inventory report", "server_id", row.ID)
			if err := r.pool.DiscardReport(ctx, row.ServerReport); err != nil {
				slog.Default().Warn("inventory repair unavailable", "server_id", row.ID)
			}
			continue
		}
		decoded[row.ID] = publication{binding: binding, nonce: string(row.Nonce), version: row.Version, data: data}
	}
	return decoded
}

// Share only the expensive payload read and decode. The final transaction
// and permission check belong to each reader.
func (r *Reports) prepare(ctx context.Context, id uuid.UUID, ids []uuid.UUID) (publications, error) {
	key := fmt.Sprintf("rows:%s:%t:%v", id, ids == nil, ids)
	load := func() (any, error) {
		rows, err := r.pool.ReadPublications(ctx, id, ids)
		if err != nil {
			return nil, err
		}
		return r.decodePublications(ctx, rows, nil, 0), ctx.Err()
	}
	read := r.inflight.DoChan(key, load)
	var result singleflight.Result
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result = <-read:
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if result.Shared && (errors.Is(result.Err, context.Canceled) || errors.Is(result.Err, context.DeadlineExceeded)) {
		result.Val, result.Err = load()
	}
	if result.Err != nil {
		return nil, result.Err
	}
	return result.Val.(publications), nil
}

func (r *Reports) readEnvironment(ctx context.Context, id uuid.UUID, scope db.EnvironmentTargets, days int) (Snapshot, error) {
	known, err := r.prepare(ctx, id, scope.ServerIDs())
	if err != nil {
		return Snapshot{}, err
	}
	return r.current(ctx, id, scope, days, known)
}

func (r *Reports) current(ctx context.Context, id uuid.UUID, scope db.EnvironmentTargets, days int, known publications) (Snapshot, error) {
	rows, err := r.pool.ReadInventory(ctx, id, scope, days, known.nonces()...)
	if err != nil {
		return Snapshot{}, err
	}
	use := directoryView
	if days > 0 {
		use = overviewView
	}
	view, _ := r.project(ctx, rows, scope, &known, use)
	return view, nil
}

type projection uint8

const (
	directoryView projection = iota
	overviewView
	metricView
)

func (r *Reports) project(ctx context.Context, rows db.InventoryRows, scope db.EnvironmentTargets, cache *publications, use projection) (Snapshot, map[uuid.UUID]string) {
	view, names := environmentView(rows.CensusRows)
	view.listeners = rows.Listeners
	now := rows.Now
	if use == metricView {
		// Expiring counts must not shorten the lifetime of unrelated gauges.
		now = now.Add(viewLifetime)
	}
	*cache = r.decodePublications(ctx, rows.Servers, *cache, now.Add(-db.ReportLifetime).UnixMicro())
	view.Servers = make([]Server, len(rows.Servers))
	zoneCount := 0
	for id, entry := range *cache {
		if scope.WholeParent(db.ServerParent(id)) {
			zoneCount += len(entry.data.Zones)
		} else {
			zoneCount += len(scope[db.ServerParent(id)])
		}
	}
	view.Zones = make([]Zone, 0, zoneCount)
	for i := range rows.Servers {
		row := &rows.Servers[i]
		item := &view.Servers[i]
		*item = serverView(row.ServerRecord, names)
		item.storage = row.TargetKey
		item.Degraded = row.Degraded
		item.Incomplete = true
		full := scope.WholeParent(db.ServerParent(item.ID))
		offline := item.TestStatus == "failed" || item.storage == ""
		item.Pending = full && !offline && row.Failures == 0
		item.RefreshPending = full && !offline && (row.RefreshPending || row.JobID == 0)
		item.RefreshFailed = full && (row.Failures > 0 || row.RefreshPending && offline)
		entry, ok := (*cache)[row.ID]
		if !ok {
			continue
		}
		if full {
			item.ObservedAt = time.UnixMicro(row.ObservedAt).UTC()
			item.Pending = item.TestStatus != "failed" && (row.CountsPending() || row.RefreshPending)
		}
		item.expiresAt = time.UnixMicro(row.CompletedAt).UTC().Add(db.ReportLifetime)
		if !full {
			// A selected-zone grant must not expose the registration's
			// renewal time. Serve only through the next common minute.
			next := now.Truncate(time.Minute).Add(time.Minute)
			if item.expiresAt.Before(next) {
				item.expiresAt = time.Time{}
				continue
			}
			item.expiresAt = next
		}
		view.addInventory(item, entry.data, scope, row.Marks, now, use)
		if row.Counting && item.Incomplete && full {
			item.Pending = true
		}
	}
	if use == metricView {
		view.logicalMetrics()
	}
	return view, names
}

func (s *Snapshot) addInventory(item *Server, data reportData, scope db.EnvironmentTargets, marks map[string]db.InventoryMark, now time.Time, use projection) {
	s.includeExpiry(item.expiresAt)
	item.RecordModel = data.Model
	item.ZonesRead = true
	// An addition need not share an apex with any published row. Only
	// whole-registration readers can infer that something is missing.
	if scope.WholeParent(db.ServerParent(item.ID)) {
		for _, mark := range marks {
			if mark.Adding || mark.Withdrawn {
				item.catalogGap = true
				break
			}
		}
	}
	item.Incomplete = item.catalogGap
	for _, zone := range data.Zones {
		id := zone.ID
		if !scope.Allows(db.ServerParent(item.ID), id) {
			continue
		}
		mark := marks[zone.Identity.Object]
		if mark.Signing {
			zone.DNSSEC = server.DNSSECDeferred
		}
		counts := zone.counts(mark, now)
		// Only the overview can show a dated sample awaiting periodic renewal.
		if use == overviewView && counts == nil && !mark.Withdrawn && !mark.Signing {
			counts = zone.observation(now)
			if counts != nil {
				item.Pending = true
			}
		}
		if counts != nil {
			s.includeExpiry(counts.ExpiresAt())
			if use == overviewView && counts.ObservedAt.Before(item.ObservedAt) {
				item.ObservedAt = counts.ObservedAt
			}
		}
		item.Incomplete = item.Incomplete || counts == nil
		itemZone := Zone{
			EnvironmentID: item.EnvironmentID, EnvironmentName: item.EnvironmentName,
			ServerID: item.ID, ServerName: item.Name, Provider: item.Provider,
			ZoneID: id, ZoneName: zone.Name, Kind: zone.Identity.Kind, DNSSEC: zone.DNSSEC,
			identity: zone.Identity, serial: zone.Serial, withdrawn: mark.Withdrawn, disputed: marks[zone.Identity.Apex].Adding, Counts: counts,
		}
		s.Zones = append(s.Zones, itemZone)
	}
}

// A count or scoped view can expire before its enclosing publication.
func (s *Snapshot) includeExpiry(deadline time.Time) {
	if s.expiresAt == nil || deadline.Before(*s.expiresAt) {
		s.expiresAt = &deadline
	}
}

// InvalidateUntrackedItems is a best-effort hint after a grant. A normal
// periodic renewal covers a missed hint without calling the provider here.
func (r *Reports) InvalidateUntrackedItems(ctx context.Context, env uuid.UUID, targets []authz.ResourceTarget) {
	expected := make(db.EnvironmentTargets)
	for _, target := range targets {
		if target.Parent.Kind != db.ServerKind {
			continue
		}
		if expected[target.Parent] == nil {
			expected[target.Parent] = map[string]bool{}
		}
		expected[target.Parent][target.ItemID] = true
	}
	rows, err := r.pool.ReadPublications(ctx, env, expected.ServerIDs())
	if err != nil {
		return
	}
	for i := range rows {
		row := &rows[i]
		report, err := r.open(row.ServerReport, row.ConfigurationUpdatedAt)
		if err != nil {
			continue
		}
		for _, z := range report.Zones {
			delete(expected[db.ServerParent(row.ID)], z.ID)
		}
		if len(expected[db.ServerParent(row.ID)]) == 0 {
			delete(expected, db.ServerParent(row.ID))
		}
	}
	if err := r.pool.RequestZoneRefresh(ctx, env, expected.ServerIDs()); err != nil {
		slog.Default().Warn("zone inventory refresh unavailable", "environment_id", env)
	}
}
