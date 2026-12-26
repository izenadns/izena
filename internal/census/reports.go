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
	"golang.org/x/sync/singleflight"
)

const maxReportBytes = 16 << 20

var errInvalidReport = errors.New("invalid census report")

// Reports stores an encrypted directory and aggregates. No record contents,
// permissions or credentials belong in the shared observation.
type Reports struct {
	pool     *db.Pool
	key      secrets.MasterKey
	inflight singleflight.Group
}

func NewReports(pool *db.Pool, key secrets.MasterKey) *Reports {
	return &Reports{pool: pool, key: key}
}

type reportData struct {
	Model string
	Zones []reportZone
}

type reportZone struct {
	Identity         server.ZoneIdentity
	ID, Name, DNSSEC string
	Serial           *int64                     `json:",omitempty"`
	Counts           *server.ObservedZoneCounts `json:",omitempty"`
	CountsStale      bool                       `json:",omitempty"`
}

func (z reportZone) counts(mark db.InventoryMark, now time.Time) *server.ObservedZoneCounts {
	if z.CountsStale || mark.Revision != 0 {
		return nil
	}
	return z.observation(now)
}

func (z reportZone) observation(now time.Time) *server.ObservedZoneCounts {
	if z.Counts == nil || !z.Counts.ExpiresAt().After(now) {
		return nil
	}
	return z.Counts
}

func reportBinding(report db.ServerReport, configuredAt time.Time) []byte {
	return fmt.Appendf(nil, "izena:inventory:v2:%s:%d:%d:%d:%d:%d", report.ServerID, configuredAt.UnixMicro(),
		report.Revision, report.JobID, report.ObservedAt, report.CompletedAt)
}

func (r *Reports) directory(inventory server.ServerInventory) (reportData, error) {
	if inventory.RecordModel != "records" && inventory.RecordModel != "rrsets" {
		return reportData{}, errInvalidReport
	}
	data := reportData{Model: inventory.RecordModel, Zones: make([]reportZone, len(inventory.Zones))}
	for i, zone := range inventory.Zones {
		if zone.ID == "" {
			return reportData{}, errInvalidReport
		}
		identity, err := server.InventoryIdentity(r.key, zone.ID, zone.Name, zone.Kind, zone.Transfer)
		if err != nil {
			return reportData{}, err
		}
		data.Zones[i] = reportZone{Identity: identity, ID: zone.ID, Name: zone.Name, DNSSEC: zone.DNSSEC, Serial: zone.Serial}
	}
	return data, nil
}

var errReportTooLarge = errors.New("inventory exceeds cache capacity")

func (r *Reports) seal(report db.ServerReport, configuredAt time.Time, data reportData) (db.ServerReport, error) {
	plain, err := json.Marshal(data)
	if err != nil {
		return db.ServerReport{}, errInvalidReport
	}
	if len(plain) > maxReportBytes {
		return db.ServerReport{}, errReportTooLarge
	}
	envelope, err := r.key.Encrypt(plain, reportBinding(report, configuredAt))
	if err != nil {
		return db.ServerReport{}, err
	}
	report.Nonce, report.Ciphertext, report.Version = envelope.Nonce, envelope.Ciphertext, envelope.Version
	return report, nil
}

// Concurrent consumers may share the decode of an immutable publication.
// Each caller projects its own authorization, marks and expiration afterward.
func (r *Reports) open(report db.ServerReport, configuredAt time.Time) (reportData, error) {
	binding := reportBinding(report, configuredAt)
	key := string(binding) + ":" + string([]byte{report.Version}) + string(report.Nonce)
	data, err, _ := r.inflight.Do(key, func() (any, error) { return r.decode(report, binding) })
	if err != nil {
		return reportData{}, err
	}
	return data.(reportData), nil
}

func (r *Reports) decode(report db.ServerReport, binding []byte) (reportData, error) {
	if report.JobID <= 0 || report.Revision <= 0 || report.ObservedAt <= 0 || report.CompletedAt < report.ObservedAt || len(report.Ciphertext) > maxReportBytes+16 {
		return reportData{}, errInvalidReport
	}
	plain, err := r.key.Decrypt(secrets.Envelope{Version: report.Version, Nonce: report.Nonce, Ciphertext: report.Ciphertext}, binding)
	if err != nil {
		return reportData{}, errInvalidReport
	}
	var data reportData
	if json.Unmarshal(plain, &data) != nil || data.Zones == nil || data.Model != "records" && data.Model != "rrsets" {
		return reportData{}, errInvalidReport
	}
	for _, zone := range data.Zones {
		if zone.Identity.Object == "" || zone.ID == "" {
			return reportData{}, errInvalidReport
		}
		if counts := zone.Counts; counts != nil {
			if counts.ObservedAt.IsZero() || counts.RecordsByType == nil || (counts.RRsetsByType != nil) != (data.Model == "rrsets") {
				return reportData{}, errInvalidReport
			}
			for _, byType := range []map[string]int64{counts.RecordsByType, counts.RRsetsByType} {
				for typ, count := range byType {
					if typ == "" || count <= 0 {
						return reportData{}, errInvalidReport
					}
				}
			}
		}
	}
	return data, nil
}

func (r *Reports) evidence(z server.ZoneIdentity) (db.InventoryIdentity, error) {
	encoded, err := json.Marshal(z)
	if err != nil {
		return db.InventoryIdentity{}, err
	}
	digest, err := r.key.KeyedDigest("inventory-comparison-v1", encoded)
	return db.InventoryIdentity{Digest: base64.RawURLEncoding.EncodeToString(digest), Apex: z.Apex}, err
}

// A page and an exact read use the same live evidence. The absence of a
// zone on a page says nothing. Only an exact lookup can confirm a deletion.
func (r *Reports) ObserveZone(ctx context.Context, record db.ServerRecord, id string, owner uuid.UUID, zone *server.Zone) error {
	_, _, err := r.observe(ctx, record, owner, map[string]liveZone{id: {zone: zone}})
	return err
}

func (r *Reports) ObservePage(ctx context.Context, record db.ServerRecord, zones []server.Zone) error {
	live := make(map[string]liveZone, len(zones))
	for i := range zones {
		live[zones[i].ID] = liveZone{zone: &zones[i]}
	}
	row, matches, err := r.observe(ctx, record, uuid.Nil, live)
	if err != nil || len(matches) == 0 {
		return err
	}
	now, stale, err := r.pool.CurrentSamples(ctx, row)
	if err != nil || now.IsZero() {
		return err
	}
	for id, z := range matches {
		if !stale[z.Identity.Object] {
			live[id].zone.ObservedCounts = z.counts(db.InventoryMark{}, now)
		}
	}
	return nil
}

type liveZone struct {
	zone     *server.Zone
	identity server.ZoneIdentity
}

func (r *Reports) observe(ctx context.Context, record db.ServerRecord, owner uuid.UUID, live map[string]liveZone) (db.ObservedServer, map[string]*reportZone, error) {
	fresh := make(map[string]db.InventoryIdentity, len(live))
	for id, z := range live {
		var metadata server.Zone
		if z.zone != nil {
			metadata = *z.zone
		}
		identity, err := server.InventoryIdentity(r.key, id, metadata.Name, metadata.Kind, metadata.Transfer)
		if err != nil {
			return db.ObservedServer{}, nil, err
		}
		z.identity = identity
		live[id] = z
		var evidence db.InventoryIdentity
		if z.zone != nil {
			evidence, err = r.evidence(identity)
			if err != nil {
				return db.ObservedServer{}, nil, err
			}
		}
		fresh[z.identity.Object] = evidence
	}
	var origin db.ObservedServer
	var samples map[string]*reportZone
	err := r.pool.CompareZones(ctx, record, fresh, owner, func(row db.ObservedServer) (db.ZoneComparison, error) {
		data, err := r.open(row.ServerReport, row.ConfigurationUpdatedAt)
		if err != nil {
			return db.ZoneComparison{}, r.pool.DiscardReport(ctx, row.ServerReport)
		}
		disputed, matched := data.compare(live)
		if row.ID == record.ID {
			origin, samples = row, matched
		}
		return disputed, nil
	})
	return origin, samples, err
}

func (data reportData) compare(live map[string]liveZone) (db.ZoneComparison, map[string]*reportZone) {
	matched := make(map[string]*reportZone, len(live))
	for i := range data.Zones {
		z := &data.Zones[i]
		if _, ok := live[z.ID]; ok {
			matched[z.ID] = z
		}
	}
	var changes db.ZoneComparison
	for id, z := range live {
		old := matched[id]
		switch {
		case old == nil && z.zone == nil:
			continue
		case old == nil || z.zone == nil || !old.Identity.Equal(z.identity):
			changes.Membership = append(changes.Membership, z.identity.Object)
		case server.SerialChanged(old.Serial, z.zone.Serial):
			changes.Counts = append(changes.Counts, z.identity.Object)
		case server.SameSerial(old.Serial, z.zone.Serial):
			continue
		}
		delete(matched, id)
	}
	return changes, matched
}
