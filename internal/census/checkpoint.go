package census

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

// Checkpoint keeps the worker's copy of the exact listing it may enrich.
type Checkpoint struct {
	report db.ServerReport
	data   reportData
}

func (r *Reports) Withdraw(ctx context.Context, a db.ServerAttempt, conflict *server.InventoryConflict) error {
	identity, err := server.InventoryIdentity(r.key, conflict.ID, conflict.Name, "", nil)
	if err != nil {
		return err
	}
	return r.pool.WithdrawCheckpointZone(ctx, a, identity.Object, identity.Apex, conflict.CountsOnly)
}

// Checkpoint commits complete metadata before the first detail read. It
// selects a visit order without changing the catalog or its positions.
func (r *Reports) Checkpoint(ctx context.Context, a *db.ServerAttempt, configured time.Time, inventory *server.ServerInventory) (Checkpoint, error) {
	var c Checkpoint
	var err error
	c.data, err = r.directory(*inventory)
	if err != nil {
		return c, err
	}
	previous, err := r.pool.ReadServerReports(ctx, uuid.Nil, []uuid.UUID{a.ServerID})
	if err != nil {
		return c, err
	}
	now, err := r.pool.DatabaseTime(ctx)
	if err != nil {
		return c, err
	}
	a.ConfiguredAt = configured
	c.report = db.ServerReport{ServerID: a.ServerID, JobID: a.JobID, Revision: a.Revision, ObservedAt: a.StartedAt, CompletedAt: now.UnixMicro()}
	var prior db.ObservedServer
	var old reportData
	if len(previous) > 0 {
		// A complete listing stands on its own. Only carry forward samples
		// from a readable publication for this configuration.
		if data, err := r.open(previous[0].ServerReport, configured); err == nil {
			prior, old = previous[0], data
		}
	}
	var busy map[string]bool
	if !a.ListingOnly {
		keys, err := r.pool.InventoryBusyKeys(ctx, a.ServerID)
		if err != nil {
			return c, err
		}
		busy = make(map[string]bool, len(keys))
		for _, key := range keys {
			busy[key] = true
		}
	}
	serials, changed := c.prepare(inventory, old, prior.Marks, busy, *a)
	identities := make(map[string]db.InventoryIdentity, len(c.data.Zones))
	for i := range c.data.Zones {
		z := &c.data.Zones[i]
		evidence, err := r.evidence(z.Identity)
		if err != nil {
			return c, err
		}
		if _, changed := serials[z.Identity.Object]; changed {
			evidence.MatchingAliases = make(map[uuid.UUID][]byte)
		}
		identities[z.Identity.Object] = evidence
	}
	if len(serials) > 0 {
		if err := r.matchAliasSerials(ctx, a.ServerID, serials, identities); err != nil {
			return c, err
		}
	}
	// A live observation may have contradicted the old catalog and then
	// reverted. Retire that detail when this walk covers its mark, even
	// if the two published listings happen to agree.
	for key, mark := range prior.Marks {
		if mark.Withdrawn || mark.Signing || !mark.Adding && mark.Revision <= a.Revision {
			changed[key] = true
		}
	}
	for key := range changed {
		item := identities[key]
		item.Changed = true
		identities[key] = item
	}
	report, err := r.seal(c.report, configured, c.data)
	if errors.Is(err, errReportTooLarge) {
		for i := range c.data.Zones {
			c.data.Zones[i].Counts = nil
			c.data.Zones[i].CountsStale = false
		}
		report, err = r.seal(c.report, configured, c.data)
		if errors.Is(err, errReportTooLarge) {
			// Even the complete metadata won't fit. Its observations can
			// still contradict the previous listing and cached details.
			_, retireErr := r.pool.SaveListing(ctx, *a, prior.Nonce, nil, identities)
			return c, errors.Join(err, retireErr)
		}
	}
	if err != nil {
		return c, err
	}
	ok, err := r.pool.SaveListing(ctx, *a, prior.Nonce, &report, identities)
	if err != nil {
		return c, err
	}
	if !ok {
		return c, db.ErrServerChanged
	}
	a.Checkpoint = report.Nonce
	return c, nil
}

// Compare publications outside the write transaction. SaveListing verifies
// their nonces before allowing any alias to keep a sample.
func (r *Reports) matchAliasSerials(ctx context.Context, id uuid.UUID, serials map[string]*reportZone, identities map[string]db.InventoryIdentity) error {
	peers, err := r.pool.ReadAliasReports(ctx, id)
	if err != nil {
		return err
	}
	for _, peer := range peers {
		if peer.ID == id || peer.JobID == 0 {
			continue
		}
		data, err := r.open(peer.ServerReport, peer.ConfigurationUpdatedAt)
		if err != nil {
			continue
		}
		for _, z := range data.Zones {
			key := z.Identity.Object
			if fresh := serials[key]; fresh != nil && z.Identity.Equal(fresh.Identity) && server.SameSerial(z.Serial, fresh.Serial) {
				identities[key].MatchingAliases[peer.ID] = peer.Nonce
			}
		}
	}
	return nil
}

// A new listing never renews an old sample. Only periodic work visits zones.
func (c *Checkpoint) prepare(inventory *server.ServerInventory, old reportData, marks map[string]db.InventoryMark, busy map[string]bool, a db.ServerAttempt) (map[string]*reportZone, map[string]bool) {
	serials := make(map[string]*reportZone)
	changed := make(map[string]bool)
	previous := make(map[string]*reportZone, len(old.Zones))
	for i := range old.Zones {
		previous[old.Zones[i].ID] = &old.Zones[i]
	}
	now := time.UnixMicro(c.report.CompletedAt)
	var visits []int
	for i := range c.data.Zones {
		z := &c.data.Zones[i]
		mark := marks[z.Identity.Object]
		prev := previous[z.ID]
		delete(previous, z.ID)
		sameZone := prev != nil && prev.Identity.Equal(z.Identity)
		serialChanged := sameZone && server.SerialChanged(prev.Serial, z.Serial)
		if serialChanged {
			serials[z.Identity.Object] = z
		}
		if prev != nil && (!sameZone || serialChanged) {
			changed[z.Identity.Object] = true
		}
		inFlight := busy[z.Identity.Object] || mark.Revision > a.Revision
		if sameZone && !mark.Withdrawn && !mark.Signing && old.Model == c.data.Model && prev.observation(now) != nil {
			sameVersion := server.SameSerial(z.Serial, prev.Serial)
			z.Counts = prev.Counts
			z.CountsStale = prev.CountsStale || !sameVersion || inFlight || mark.Revision != 0
			if a.ListingOnly && sameVersion && z.DNSSEC == server.DNSSECDeferred {
				z.DNSSEC = prev.DNSSEC
			}
		}
		if !a.ListingOnly && !inFlight {
			visits = append(visits, i)
		}
	}
	for _, removed := range previous {
		changed[removed.Identity.Object] = true
	}
	if len(visits) > 1 {
		// Rotate equivalent candidates before prioritizing missing and oldest
		// observations so a repeatedly throttled prefix cannot monopolize work.
		start := int(a.JobID % int64(len(visits)))
		visits = append(slices.Clone(visits[start:]), visits[:start]...)
		observed := func(i int) int64 {
			if sample := c.data.Zones[i].Counts; sample != nil {
				return sample.ObservedAt.UnixMicro()
			}
			return 0
		}
		slices.SortStableFunc(visits, func(i, j int) int { return cmp.Compare(observed(i), observed(j)) })
	}
	inventory.DetailOrder = visits
	return serials, changed
}

func (c *Checkpoint) enrich(inventory server.ServerInventory) error {
	if len(inventory.Zones) != len(c.data.Zones) {
		return errInvalidReport
	}
	observed := time.UnixMicro(c.report.CompletedAt).UTC()
	for i, detail := range inventory.Zones {
		z := &c.data.Zones[i]
		if detail.ID != z.ID {
			return errInvalidReport
		}
		z.DNSSEC = detail.DNSSEC
		if detail.Counts != nil {
			z.Counts = &server.ObservedZoneCounts{ObservedAt: observed, ZoneCounts: *detail.Counts}
			z.CountsStale = false
		}
	}
	return nil
}

// Publish only replaces this job's own checkpoint. Oversized enrichment
// leaves the listing and any eligible prior counts available.
func (r *Reports) Publish(ctx context.Context, a db.ServerAttempt, inventory server.ServerInventory, c Checkpoint) error {
	if a.ListingOnly {
		return nil // SaveListing already released this claim.
	}
	if err := c.enrich(inventory); err != nil {
		return err
	}
	report, err := r.seal(c.report, a.ConfiguredAt, c.data)
	if err != nil && !errors.Is(err, errReportTooLarge) {
		return err
	}
	return r.pool.CompleteServerWork(ctx, a, DefaultInterval, false, func(ctx context.Context) error {
		if err != nil {
			return nil
		}
		return r.pool.SaveInventoryCounts(ctx, report)
	})
}
