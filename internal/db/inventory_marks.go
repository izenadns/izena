package db

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// Every mark invalidates counts. Structural changes also suppress metadata
// until the next complete listing, even if a record edit follows them.
type InventoryMark struct {
	bun.BaseModel              `bun:"table:inventory_marks,alias:inventory_marks"`
	ServerID                   uuid.UUID
	ZoneKey                    string
	Revision                   int64
	Signing, Withdrawn, Adding bool
}

func (p *Pool) lockAliasWork(ctx context.Context, q bun.Tx, id uuid.UUID) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	sel := zoneAliases(q, id).
		Join("JOIN server_work w ON w.server_id = s.id AND w.kind = ?", InventoryWork).Order("s.id")
	if p.engine == enginePostgres {
		// Keep registrations stable against health and membership changes.
		// Only the inventory rows need exclusive access. Other zones can fill.
		sel.For("SHARE OF s FOR UPDATE OF w")
	}
	if err := sel.Scan(ctx, &ids); err != nil {
		return nil, queryError("lock storage inventory", err)
	}
	if len(ids) == 0 {
		return nil, ErrServerChanged
	}
	return ids, nil
}

// Membership changes supersede the listing. Other changes can race a
// publication safely because their marks remain newer than that walk.
func (p *Pool) markInventory(ctx context.Context, q bun.Tx, id uuid.UUID, effect DispatchEffect, apex string, keys ...string) error {
	work := q.NewUpdate().Model((*serverWork)(nil)).Where("server_id = ? AND kind = ?", id, InventoryWork)
	work.Set("revision = revision + 1")
	wide := effect == DeleteDispatch || effect == MembershipDispatch || effect == CreateDispatch
	if wide || effect == SigningDispatch {
		work.Set("requested = requested + 1, job_id = 0, running = FALSE, lease_until = 0")
	}
	var rev int64
	if err := work.Returning("revision").Scan(ctx, &rev); err != nil {
		return queryError("advance inventory revision", err)
	}
	if len(keys) > maxInventoryEvidence {
		return p.discardInventory(ctx, q, id)
	}
	var marks []InventoryMark
	for _, key := range keys {
		if key == "" {
			continue
		}
		marks = append(marks, InventoryMark{
			ServerID: id, ZoneKey: key, Revision: rev,
			Withdrawn: wide, Signing: effect == SigningDispatch,
		})
	}
	// A new or moved zone can compete for an apex even when its ID has
	// never appeared in the published catalog.
	if apex != "" {
		marks = append(marks, InventoryMark{ServerID: id, ZoneKey: apex, Revision: rev, Adding: true})
	}
	_, err := q.NewInsert().Model(&marks).On("CONFLICT (server_id, zone_key) DO UPDATE").
		Set("revision = excluded.revision").
		Set("signing = inventory_marks.signing OR excluded.signing").
		Set("withdrawn = inventory_marks.withdrawn OR excluded.withdrawn").
		Set("adding = inventory_marks.adding OR excluded.adding").Exec(ctx)
	if err != nil {
		return queryError("withdraw changed inventory facts", err)
	}
	return p.boundInventory(ctx, q, id)
}

const maxInventoryEvidence = 8192

// Bound both kinds of temporary evidence under the inventory work lock.
// On overflow no old sample or in-flight walk may survive losing its marks.
func (p *Pool) boundInventory(ctx context.Context, q bun.Tx, id uuid.UUID) error {
	var overflow bool
	if err := q.NewSelect().ColumnExpr(`EXISTS (SELECT 1 FROM inventory_marks WHERE server_id = ? LIMIT 1 OFFSET ?)
		OR EXISTS (SELECT 1 FROM inventory_checks WHERE server_id = ? LIMIT 1 OFFSET ?)`, id, maxInventoryEvidence, id, maxInventoryEvidence).Scan(ctx, &overflow); err != nil {
		return queryError("check inventory capacity", err)
	}
	if !overflow {
		return nil
	}
	return p.discardInventory(ctx, q, id)
}

func (p *Pool) discardInventory(ctx context.Context, q bun.Tx, id uuid.UUID) error {
	if _, err := q.NewUpdate().Model((*serverWork)(nil)).Where("server_id = ? AND kind = ?", id, InventoryWork).
		Set("revision = revision + 1, requested = requested + 1, job_id = 0, running = FALSE, lease_until = 0").Exec(ctx); err != nil {
		return queryError("reschedule discarded inventory", err)
	}
	for _, table := range []string{"server_reports", "inventory_marks", "inventory_checks"} {
		if _, err := q.NewDelete().Table(table).Where("server_id = ?", id).Exec(ctx); err != nil {
			return queryError("discard inventory", err)
		}
	}
	return nil
}

func loadMarks(ctx context.Context, q bun.IDB, rows []ObservedServer) error {
	byID := make(map[uuid.UUID]*ObservedServer, len(rows))
	for i := range rows {
		row := &rows[i]
		if row.JobID > 0 {
			byID[row.ID] = row
		}
	}
	if len(byID) == 0 {
		return nil
	}
	var marks []InventoryMark
	ids := slices.Collect(maps.Keys(byID))
	if err := q.NewSelect().Model(&marks).Where("server_id IN (?)", bun.List(ids)).Scan(ctx); err != nil {
		return queryError("read inventory invalidations", err)
	}
	for _, mark := range marks {
		row := byID[mark.ServerID]
		if row.Marks == nil {
			row.Marks = make(map[string]InventoryMark)
		}
		row.Marks[mark.ZoneKey] = mark
	}
	return nil
}

// Only an unpublished listing can still replace the zone identities or
// serials. The same job's detail pass can only add counts and signing data.
const listingInFlight = "w.running AND w.job_id <> COALESCE(r.job_id, 0)"
const listingJob = "CASE WHEN " + listingInFlight + " THEN w.job_id ELSE 0 END AS listing_job"

// ReadAliasReports loads only the publications a fresh observation can
// contradict. No ciphertext is decoded under a database lock.
func (p *Pool) ReadAliasReports(ctx context.Context, id uuid.UUID) ([]ObservedServer, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var rows []ObservedServer
	err = p.reportRows(q).Column("s.id", "s.configuration_updated_at", "r.*").ColumnExpr(listingJob).
		Where("s.id IN (?)", zoneAliases(q, id)).Scan(ctx, &rows)
	return rows, queryError("read alias catalogs", err)
}

type ZoneComparison struct {
	jobID              int64
	Membership, Counts []string
}

type InventoryIdentity struct {
	Digest, Apex string
	Changed      bool
	// Non-nil only on a serial change. Each nonce identifies an alias
	// publication already at the new serial.
	MatchingAliases map[uuid.UUID][]byte
}

var errReportChanged = errors.New("inventory publication changed during comparison")

// A detail read can withdraw its own checkpoint and matching aliases only
// while the job still owns that exact publication.
func (p *Pool) WithdrawCheckpointZone(ctx context.Context, a ServerAttempt, key, apex string, countsOnly bool) error {
	return p.cacheWrite(ctx, key, func(ctx context.Context, q bun.Tx) error {
		ids, err := p.lockAliasWork(ctx, q, a.ServerID)
		if err != nil {
			return err
		}
		owned, err := p.reportRows(q).Where("s.id = ? AND s.configuration_updated_at = ?", a.ServerID, p.dbTime(a.ConfiguredAt)).
			Where("w.running AND w.lease_until > ? AND w.job_id = ?", p.clockMicros(), a.JobID).
			Where("r.job_id = w.job_id AND r.nonce = ?", a.Checkpoint).Exists(ctx)
		if err != nil || !owned {
			return queryError("check disputed inventory checkpoint", err)
		}
		effect := MembershipDispatch
		if countsOnly {
			effect = CountDispatch
		} else if err := p.DeferServerWork(ctx, a, WorkLease); err != nil {
			// A structural withdrawal ends the claim. Apply the retry floor
			// while we still own it, just as for an interrupted walk.
			return err
		}
		for _, id := range ids {
			if err := p.markInventory(ctx, q, id, effect, apex, key); err != nil {
				return err
			}
		}
		return p.InvalidateZoneReads(ctx, a.ServerID, key)
	})
}

// CompareZones orders one live page or exact read against each alias.
// Decode outside the write lock. Recompare once if the listing changed.
// A second replacement cannot erase an observed contradiction. Only its
// affected keys are invalidated. Counting never changes the listing.
func (p *Pool) CompareZones(ctx context.Context, origin ServerRecord, fresh map[string]InventoryIdentity, winner uuid.UUID, compare func(ObservedServer) (ZoneComparison, error)) error {
	for recheck := true; ; recheck = false {
		rows, err := p.ReadAliasReports(ctx, origin.ID)
		if err != nil {
			return err
		}
		seen := make(map[uuid.UUID]ZoneComparison, len(rows))
		needsLock := len(rows) == 0
		for _, row := range rows {
			if row.JobID == 0 {
				needsLock = true
				continue
			}
			comparison, err := compare(row)
			if err != nil {
				return err
			}
			comparison.jobID = row.JobID
			seen[row.ID] = comparison
			needsLock = needsLock || row.ListingJob > 0 || len(comparison.Membership)+len(comparison.Counts) > 0
		}
		if !needsLock {
			return nil
		}
		err = p.compareZones(ctx, origin, fresh, winner, seen, recheck)
		if !errors.Is(err, errReportChanged) {
			return err
		}
	}
}

func (p *Pool) compareZones(ctx context.Context, origin ServerRecord, fresh map[string]InventoryIdentity, winner uuid.UUID, seen map[uuid.UUID]ZoneComparison, recheck bool) error {
	keys := slices.Collect(maps.Keys(fresh))
	var key string
	if len(keys) == 1 {
		key = keys[0]
	}
	return p.cacheWrite(ctx, key, func(ctx context.Context, q bun.Tx) error {
		ids, err := p.lockAliasWork(ctx, q, origin.ID)
		if err != nil {
			return err
		}
		binding := q.NewSelect().Table("servers").Where("id = ? AND configuration_updated_at = ? AND target_key = ?", origin.ID, p.dbTime(origin.ConfigurationUpdatedAt), origin.TargetKey)
		if len(origin.Members) > 0 {
			binding.Where("last_tested_at IS NOT DISTINCT FROM ?", p.nullableDBTime(origin.LastTestedAt))
		}
		ok, err := binding.Exists(ctx)
		if err != nil {
			return queryError("verify live zone binding", err)
		}
		if !ok {
			return ErrServerChanged
		}
		if winner != uuid.Nil {
			active, err := q.NewSelect().Model((*ZoneRead)(nil)).Where("id = ? AND server_id = ? AND zone_key = ? AND ciphertext IS NULL", winner, origin.ID, key).Exists(ctx)
			if err != nil {
				return queryError("verify live inventory observation", err)
			}
			if !active {
				return ErrServerChanged
			}
		}
		var active []string
		if err := p.activeDispatches(q, origin.ID).Column("d.zone_key").Scan(ctx, &active); err != nil {
			return queryError("check overlapping dispatches", err)
		}
		if len(active) > 0 {
			fresh = maps.Clone(fresh)
		}
		for _, key := range active {
			if key == "" {
				return nil
			}
			delete(fresh, key)
		}
		var current []ObservedServer
		if err := p.reportRows(q).Column("s.id", "r.job_id").ColumnExpr(listingJob).
			Where("s.id IN (?)", bun.List(ids)).Scan(ctx, &current); err != nil {
			return queryError("check overlapping inventory", err)
		}
		if err := loadMarks(ctx, q, current); err != nil {
			return err
		}
		retire := make(map[string]bool)
		for _, row := range current {
			previous := seen[row.ID]
			if recheck && previous.jobID != row.JobID {
				return errReportChanged
			}
			for _, key := range previous.Membership {
				change, ok := fresh[key]
				if !ok {
					continue
				}
				// Repeated reads of a known dispute must not keep canceling
				// the listing that will settle it.
				if row.Marks[key].Withdrawn && (change.Apex == "" || row.Marks[change.Apex].Adding) {
					continue
				}
				if err := p.markInventory(ctx, q, row.ID, MembershipDispatch, change.Apex, key); err != nil {
					return err
				}
				row.ListingJob = 0
				retire[key] = true
			}
			var stale []string
			for _, key := range previous.Counts {
				if _, ok := fresh[key]; ok && !row.Marks[key].Withdrawn {
					stale = append(stale, key)
					retire[key] = true
				}
			}
			if len(stale) > 0 {
				if err := p.markInventory(ctx, q, row.ID, CountDispatch, "", stale...); err != nil {
					return err
				}
			}
			if row.ListingJob > 0 && len(fresh) > 0 {
				if err := p.recordInventoryChecks(ctx, q, row.ID, row.ListingJob, fresh); err != nil {
					return err
				}
			}
		}
		if len(retire) > 0 {
			_, err := q.NewDelete().Model((*ZoneRead)(nil)).Where("server_id IN (?) AND zone_key IN (?) AND id <> ?", bun.List(ids), bun.List(slices.Collect(maps.Keys(retire))), winner).Exec(ctx)
			return queryError("retire contradicted reads", err)
		}
		return nil
	})
}

func (p *Pool) recordInventoryChecks(ctx context.Context, q bun.Tx, id uuid.UUID, job int64, fresh map[string]InventoryIdentity) error {
	type check struct {
		bun.BaseModel  `bun:"table:inventory_checks,alias:inventory_checks"`
		ServerID       uuid.UUID
		ZoneKey        string
		JobID          int64
		IdentityDigest string
	}
	checks := make([]check, 0, len(fresh))
	for key, identity := range fresh {
		checks = append(checks, check{ServerID: id, ZoneKey: key, JobID: job, IdentityDigest: identity.Digest})
	}
	_, err := q.NewInsert().Model(&checks).
		On("CONFLICT (server_id, zone_key) DO UPDATE").
		Set("job_id = excluded.job_id").
		Set("identity_digest = CASE WHEN inventory_checks.job_id = excluded.job_id AND inventory_checks.identity_digest <> excluded.identity_digest THEN 'conflict' ELSE excluded.identity_digest END").Exec(ctx)
	if err != nil {
		return queryError("record overlapping observation", err)
	}
	return p.boundInventory(ctx, q, id)
}

// SaveListing completes a requested listing or checkpoints a periodic walk.
// Detail must replace precisely that checkpoint or publish nothing.
// A nil report retires obsolete coverage when a complete listing cannot fit.
func (p *Pool) SaveListing(ctx context.Context, a ServerAttempt, prior []byte, report *ServerReport, identities map[string]InventoryIdentity) (bool, error) {
	var changed, serials []string
	for key, identity := range identities {
		if identity.Changed {
			changed = append(changed, key)
		}
		if identity.MatchingAliases != nil {
			serials = append(serials, key)
		}
	}
	var saved bool
	err := p.cacheWrite(ctx, "", func(ctx context.Context, q bun.Tx) error {
		ids, err := p.lockAliasWork(ctx, q, a.ServerID)
		if err != nil {
			return err
		}
		guard := p.currentAttempt(q, a).
			Where("EXISTS (SELECT 1 FROM servers s WHERE s.id = server_work.server_id AND s.configuration_updated_at = ? AND s.last_test_status IS DISTINCT FROM 'failed' AND NOT "+pendingCatalogWrite+")", p.dbTime(a.ConfiguredAt), p.clockMicros())
		if report == nil {
			guard.Set("requested = requested + 1")
		} else {
			guard.Set("requested = requested - ?, failures = 0, retry_at = 0", a.Requested)
			if a.ListingOnly {
				guard.Set("running = FALSE, job_id = 0, lease_until = 0")
			}
		}
		if len(prior) > 0 {
			guard.Where("EXISTS (SELECT 1 FROM server_reports r WHERE r.server_id = server_work.server_id AND r.nonce = ?)", prior)
		}
		// Compare only the keys read while this walk was outstanding.
		var checks []struct{ ZoneKey, IdentityDigest string }
		if err := q.NewSelect().Table("inventory_checks").Column("zone_key", "identity_digest").
			Where("server_id = ? AND job_id = ?", a.ServerID, a.JobID).Scan(ctx, &checks); err != nil {
			return queryError("check concurrent reads", err)
		}
		if _, err := q.NewDelete().Table("inventory_checks").Where("server_id = ? AND job_id <= ?", a.ServerID, a.JobID).Exec(ctx); err != nil {
			return queryError("clear concurrent reads", err)
		}
		// A stale claimant must not invalidate a newer report.
		if len(checks) > 0 {
			owned, err := q.NewSelect().Table("server_work").Where("server_id = ? AND kind = ? AND job_id = ? AND running AND lease_until > ?", a.ServerID, InventoryWork, a.JobID, p.clockMicros()).Exists(ctx)
			if err != nil || !owned {
				return queryError("check inventory lease", err)
			}
		}
		conflict := false
		for _, check := range checks {
			if listed := identities[check.ZoneKey]; listed.Digest != check.IdentityDigest {
				if !conflict {
					if err := p.DeferServerWork(ctx, a, WorkLease); err != nil {
						return err
					}
				}
				if err := p.markInventory(ctx, q, a.ServerID, MembershipDispatch, listed.Apex, check.ZoneKey); err != nil {
					return err
				}
				if err := p.InvalidateZoneReads(ctx, a.ServerID, check.ZoneKey); err != nil {
					return err
				}
				conflict = true
			}
		}
		if conflict {
			return nil
		}
		res, err := guard.Exec(ctx)
		if err != nil {
			return queryError("validate inventory checkpoint", err)
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return queryError("validate inventory checkpoint", err)
		}
		if len(prior) == 0 {
			// No comparable catalog exists, including for previously absent keys.
			if err := p.InvalidateZoneReads(ctx, a.ServerID, ""); err != nil {
				return err
			}
		} else if len(changed) != 0 {
			if _, err := q.NewDelete().Model((*ZoneRead)(nil)).Where("server_id IN (?) AND zone_key IN (?)", bun.List(ids), bun.List(changed)).Exec(ctx); err != nil {
				return queryError("retire changed inventory reads", err)
			}
		}
		if len(serials) > 0 && len(ids) > 1 {
			if err := p.invalidateAliasCounts(ctx, q, a.ServerID, ids, serials, identities); err != nil {
				return err
			}
		}
		if report == nil {
			_, err := q.NewDelete().Model((*ServerReport)(nil)).Where("server_id = ? AND nonce = ?", a.ServerID, prior).Exec(ctx)
			return queryError("retire oversized inventory", err)
		}
		// The listing carries earlier edits as dated or missing samples.
		// A later structural change would have canceled this job, so any
		// newer marks are record edits, possibly over an older withdrawal.
		if _, err := q.NewDelete().Model((*InventoryMark)(nil)).
			Where("server_id = ? AND revision <= ?", a.ServerID, a.Revision).Exec(ctx); err != nil {
			return queryError("consume inventory changes", err)
		}
		if _, err := q.NewUpdate().Model((*InventoryMark)(nil)).
			Set("signing = FALSE, withdrawn = FALSE, adding = FALSE").
			Where("server_id = ? AND (signing OR withdrawn OR adding)", a.ServerID).Exec(ctx); err != nil {
			return queryError("consume catalog changes", err)
		}
		saved = true
		return saveServerReport(ctx, q, *report)
	})
	return saved, err
}

func (p *Pool) invalidateAliasCounts(ctx context.Context, q bun.Tx, id uuid.UUID, ids []uuid.UUID, keys []string, identities map[string]InventoryIdentity) error {
	var peers []ObservedServer
	if err := p.reportRows(q).Column("s.id", "r.nonce").Where("s.id IN (?) AND s.id <> ?", bun.List(ids), id).Scan(ctx, &peers); err != nil {
		return queryError("check alias samples", err)
	}
	for _, peer := range peers {
		var stale []string
		for _, key := range keys {
			nonce := identities[key].MatchingAliases[peer.ID]
			if nonce == nil || !bytes.Equal(nonce, peer.Nonce) {
				stale = append(stale, key)
			}
		}
		if len(stale) == 0 {
			continue
		}
		if err := p.markInventory(ctx, q, peer.ID, CountDispatch, "", stale...); err != nil {
			return err
		}
	}
	return nil
}

// SaveInventoryCounts runs inside the guarded completion. Any record changes
// since the listing remain separate marks over this publication.
func (p *Pool) SaveInventoryCounts(ctx context.Context, report ServerReport) error {
	tx := p.transaction(ctx)
	if tx == nil {
		return ErrInvalidLock
	}
	return saveServerReport(ctx, tx.sql, report)
}
