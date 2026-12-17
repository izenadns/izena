package census

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func (r *Reports) readEnvironment(ctx context.Context, id uuid.UUID, scope *censusScope) (Snapshot, error) {
	var ids []uuid.UUID
	var permitted map[string]string
	if scope != nil {
		ids = slices.Collect(maps.Keys(scope.servers))
		permitted = make(map[string]string, len(scope.zones))
		for target := range scope.zones {
			key, err := r.zoneKey(target.ServerID, target.ZoneID)
			if err != nil {
				return Snapshot{}, err
			}
			permitted[key] = target.ZoneID
		}
	}
	for attempt := 0; ; attempt++ {
		rows, err := r.pool.ReadCensus(ctx, id, ids, AuditWindowDays)
		if err != nil {
			return Snapshot{}, err
		}
		view, names := r.project(ctx, rows, permitted, nil)
		changed, err := r.pool.SupersededReports(ctx, id, rows.Servers)
		if err != nil {
			return Snapshot{}, err
		}
		if len(changed) > 0 {
			if attempt == 0 {
				continue
			}
			// A continuously changing registration must not hide stable peers.
			for i := range rows.Servers {
				if changed[rows.Servers[i].ID] {
					rows.Servers[i].ServerReport = db.ServerReport{}
				}
			}
			view, names = r.project(ctx, rows, permitted, nil)
		}
		view.AuditDays = compactAuditDays(rows.Days, names, view.Servers, view.Zones)
		return view, nil
	}
}

func (r *Reports) project(ctx context.Context, rows db.CensusRows, permitted map[string]string, metrics *metricReports) (Snapshot, map[uuid.UUID]string) {
	view := Snapshot{AsOf: rows.Now}
	var previous map[int64]metricReport
	if metrics != nil {
		previous = metrics.byJob
		metrics.byJob = make(map[int64]metricReport, len(rows.Servers))
		view.Zones = make([]Zone, 0, metrics.zones)
		view.Records = make([]RecordCount, 0, metrics.records)
	}
	names := make(map[uuid.UUID]string, len(rows.Environments))
	for _, e := range rows.Environments {
		names[e.ID] = e.Name
		view.Environments = append(view.Environments, Environment{ID: e.ID, Name: e.Name})
	}
	view.Servers = make([]Server, len(rows.Servers))
	for i := range rows.Servers {
		row := &rows.Servers[i]
		item := &view.Servers[i]
		*item = serverView(row.ServerRecord, names)
		item.Incomplete = true
		item.Pending = item.TestStatus != "failed" && row.Failures == 0
		// Expiring counts must not shorten the lifetime of unrelated gauges.
		if row.JobID <= 0 || metrics != nil && row.CompletedAt <= rows.Now.Add(viewLifetime-db.ReportLifetime).UnixMicro() {
			continue
		}
		entry, known := previous[row.JobID]
		if !known {
			data, err := r.open(row.ServerReport, row.ConfigurationUpdatedAt)
			if err != nil {
				slog.Default().Warn("unreadable inventory report", "server_id", row.ID)
				if err := r.pool.DiscardReport(ctx, row.ID, row.JobID); err != nil {
					slog.Default().Warn("inventory repair unavailable", "server_id", row.ID)
				}
				continue
			}
			entry.data = data
		}
		if metrics != nil {
			binding := string(reportBinding(row.ServerReport, row.ConfigurationUpdatedAt))
			if known && (entry.binding != binding || entry.version != row.Version || entry.nonce != string(row.Nonce)) {
				// Refetch an unexpected identity on the next tick.
				continue
			}
			entry.binding, entry.version, entry.nonce = binding, row.Version, string(row.Nonce)
			if !known && !entry.data.Labels && len(entry.data.Zones) > 0 {
				if err := r.pool.RequestMetricLabels(ctx, row.ID, row.JobID); err != nil {
					slog.Default().Warn("inventory metric labels unavailable", "server_id", row.ID)
					continue
				}
				// Remember only the identity until a labeled report replaces it.
				entry.pendingLabels = true
				entry.data = reportData{}
			}
			metrics.byJob[row.JobID] = entry
			if entry.pendingLabels {
				continue
			}
		}
		item.ObservedAt = time.UnixMicro(row.ObservedAt).UTC()
		item.RefreshFailed = row.Failures > 0
		item.Pending = false
		view.addInventory(item, entry.data, permitted)
	}
	if metrics != nil {
		metrics.zones, metrics.records = len(view.Zones), len(view.Records)
	}
	return view, names
}

// Without metric labels, only exact authorized pairs need their opaque zone
// IDs restored. The overview never exposes the stored digest.
func (s *Snapshot) addInventory(item *Server, data reportData, permitted map[string]string) {
	item.RecordModel = data.Model
	item.ZonesRead = true
	item.Incomplete = false
	for _, zone := range data.Zones {
		id := zone.ID
		if !data.Labels {
			id = permitted[zone.Key]
		}
		item.Incomplete = item.Incomplete || zone.Incomplete
		s.Zones = append(s.Zones, Zone{
			EnvironmentID: item.EnvironmentID, EnvironmentName: item.EnvironmentName,
			ServerID: item.ID, ServerName: item.Name, Provider: item.Provider,
			ZoneID: id, ZoneName: zone.Name, Kind: zone.Kind, DNSSEC: zone.DNSSEC, RecordsIncomplete: zone.Incomplete,
		})
		for _, count := range zone.Counts {
			s.Records = append(s.Records, RecordCount{
				EnvironmentID: item.EnvironmentID, EnvironmentName: item.EnvironmentName,
				ServerID: item.ID, ServerName: item.Name, Provider: item.Provider,
				ZoneID: id, ZoneName: zone.Name, Model: count.Model, Type: count.Type, Count: count.Count,
			})
		}
	}
}

// InvalidateUntrackedZones is a best-effort hint after a grant. A normal
// periodic renewal covers a missed hint without calling the provider here.
func (r *Reports) InvalidateUntrackedZones(ctx context.Context, env uuid.UUID, targets []authz.ZoneTarget) {
	ids := make([]uuid.UUID, 0, len(targets))
	expected := map[uuid.UUID]map[string]bool{}
	for _, target := range targets {
		if expected[target.ServerID] == nil {
			ids = append(ids, target.ServerID)
			expected[target.ServerID] = map[string]bool{}
		}
		key, err := r.zoneKey(target.ServerID, target.ZoneID)
		if err != nil {
			return
		}
		expected[target.ServerID][key] = true
	}
	rows, err := r.pool.ReadCensus(ctx, env, ids, 0)
	if err != nil {
		return
	}
	for i := range rows.Servers {
		row := &rows.Servers[i]
		if row.JobID == 0 {
			continue
		}
		report, err := r.open(row.ServerReport, row.ConfigurationUpdatedAt)
		if err != nil {
			continue
		}
		for _, z := range report.Zones {
			delete(expected[row.ID], z.Key)
		}
		if len(expected[row.ID]) > 0 {
			if err := r.pool.RefreshMissingZone(ctx, row.ID, row.JobID); err != nil {
				slog.Default().Warn("zone inventory refresh unavailable", "server_id", row.ID)
			}
		}
	}
}
