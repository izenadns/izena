package census

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
)

const maxReportBytes = 16 << 20

var errInvalidReport = errors.New("invalid census report")

// Reports is the shared source for the overview and installation metrics.
// Only the count projection crosses the persistence boundary.
type Reports struct {
	pool   *db.Pool
	key    secrets.MasterKey
	labels bool
}

func NewReports(pool *db.Pool, key secrets.MasterKey, labels bool) *Reports {
	return &Reports{pool: pool, key: key, labels: labels}
}

type reportData struct {
	Model  string
	Labels bool
	Zones  []reportZone
}

type reportZone struct {
	Key        string
	ID         string `json:",omitempty"`
	Name       string `json:",omitempty"`
	Kind       string
	DNSSEC     string
	Incomplete bool
	Counts     []reportCount
}

type reportCount struct {
	Model string
	Type  string
	Count int64
}

func (r *Reports) zoneKey(id uuid.UUID, zone string) (string, error) {
	mac, err := r.key.KeyedDigest("inventory-zone-v1", append(id[:], zone...))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(mac), nil
}

// AddZoneCounts decorates only the authorized live page. An absent or changing
// report leaves counts unknown without preventing access to the zones.
func (r *Reports) AddZoneCounts(ctx context.Context, env, id uuid.UUID, zones []server.Zone) {
	rows, err := r.pool.ReadServerReports(ctx, env, []uuid.UUID{id})
	if err != nil || len(rows) != 1 {
		return
	}
	row := rows[0]
	data, err := r.open(row.ServerReport, row.ConfigurationUpdatedAt)
	if err != nil {
		return
	}
	changed, err := r.pool.SupersededReports(ctx, env, rows)
	if err != nil || changed[id] {
		return
	}
	r.applyZoneCounts(zones, row.ServerReport, data)
}

func (r *Reports) applyZoneCounts(zones []server.Zone, report db.ServerReport, data reportData) {
	page := make(map[string]*server.Zone, len(zones))
	for i := range zones {
		key, err := r.zoneKey(report.ServerID, zones[i].ID)
		if err != nil {
			return
		}
		page[key] = &zones[i]
	}
	for _, observed := range data.Zones {
		zone := page[observed.Key]
		if zone == nil || observed.Incomplete {
			continue
		}
		counts := &server.ObservedZoneCounts{
			ObservedAt: time.UnixMicro(report.ObservedAt).UTC(),
			ExpiresAt:  time.UnixMicro(report.CompletedAt).UTC().Add(db.ReportLifetime),
		}
		var sets int64
		for _, count := range observed.Counts {
			switch count.Model {
			case "records":
				counts.RecordCount += count.Count
			case "rrsets":
				sets += count.Count
			}
		}
		if data.Model == "rrsets" {
			counts.RRsetCount = &sets
		}
		zone.ObservedCounts = counts
	}
}

func reportBinding(report db.ServerReport, configuredAt time.Time) []byte {
	return fmt.Appendf(nil, "izena:inventory:v1:%s:%d:%d:%d:%d:%d", report.ServerID, configuredAt.UnixMicro(),
		report.Generation, report.JobID, report.ObservedAt, report.CompletedAt)
}

// Publish does the expensive encoding outside the short completion transaction.
func (r *Reports) Publish(ctx context.Context, a db.ServerAttempt, configuredAt time.Time, inventory server.ServerInventory) error {
	now, err := r.pool.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	writer := *r
	if !writer.labels {
		writer.labels, err = r.pool.MetricLabelsNeeded(ctx)
		if err != nil {
			return err
		}
	}
	report, err := writer.seal(a, configuredAt, now, inventory)
	if err != nil {
		return err
	}
	return r.pool.CompleteServerWork(ctx, a, DefaultInterval, false, func(ctx context.Context) error {
		return r.pool.SaveServerReport(ctx, report)
	})
}

func (r *Reports) seal(a db.ServerAttempt, configuredAt, completedAt time.Time, inventory server.ServerInventory) (db.ServerReport, error) {
	if inventory.RecordModel != "records" && inventory.RecordModel != "rrsets" {
		return db.ServerReport{}, errInvalidReport
	}
	data := reportData{Model: inventory.RecordModel, Labels: r.labels, Zones: make([]reportZone, len(inventory.Zones))}
	index := make(map[string]int, len(inventory.Zones))
	for i, zone := range inventory.Zones {
		if _, duplicate := index[zone.ID]; duplicate || zone.ID == "" {
			return db.ServerReport{}, errInvalidReport
		}
		index[zone.ID] = i
		key, err := r.zoneKey(a.ServerID, zone.ID)
		if err != nil {
			return db.ServerReport{}, err
		}
		data.Zones[i] = reportZone{Key: key, Kind: zone.Kind, DNSSEC: zone.DNSSEC, Incomplete: zone.RecordsIncomplete}
		if r.labels {
			data.Zones[i].ID, data.Zones[i].Name = zone.ID, zone.Name
		}
	}
	for _, count := range inventory.Records {
		i, ok := index[count.ZoneID]
		if !ok || count.Count <= 0 || (count.Model != "records" && count.Model != "rrsets") || count.Type == "" {
			return db.ServerReport{}, errInvalidReport
		}
		data.Zones[i].Counts = append(data.Zones[i].Counts, reportCount{Model: count.Model, Type: count.Type, Count: count.Count})
	}
	plain, err := json.Marshal(data)
	if err != nil || len(plain) > maxReportBytes {
		return db.ServerReport{}, errInvalidReport
	}
	report := db.ServerReport{ServerID: a.ServerID, JobID: a.JobID, Generation: a.Generation, ObservedAt: a.StartedAt, CompletedAt: completedAt.UnixMicro()}
	envelope, err := r.key.Encrypt(plain, reportBinding(report, configuredAt))
	if err != nil {
		return db.ServerReport{}, err
	}
	report.Nonce, report.Ciphertext, report.Version = envelope.Nonce, envelope.Ciphertext, envelope.Version
	return report, nil
}

func (r *Reports) open(report db.ServerReport, configuredAt time.Time) (reportData, error) {
	if report.JobID <= 0 || report.Generation <= 0 || report.ObservedAt <= 0 || report.CompletedAt < report.ObservedAt || len(report.Ciphertext) > maxReportBytes+16 {
		return reportData{}, errInvalidReport
	}
	plain, err := r.key.Decrypt(secrets.Envelope{Version: report.Version, Nonce: report.Nonce, Ciphertext: report.Ciphertext}, reportBinding(report, configuredAt))
	if err != nil {
		return reportData{}, errInvalidReport
	}
	var data reportData
	if json.Unmarshal(plain, &data) != nil || data.Zones == nil || data.Model != "records" && data.Model != "rrsets" {
		return reportData{}, errInvalidReport
	}
	for _, zone := range data.Zones {
		if zone.Key == "" || data.Labels != (zone.ID != "") || !data.Labels && zone.Name != "" {
			return reportData{}, errInvalidReport
		}
		for _, count := range zone.Counts {
			if count.Count <= 0 || count.Type == "" || count.Model != "records" && count.Model != "rrsets" {
				return reportData{}, errInvalidReport
			}
		}
	}
	return data, nil
}
