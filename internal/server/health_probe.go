package server

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

type MemberHealth struct {
	ID            uuid.UUID
	Status        string
	Code          *string
	TransportLost bool
}

const DefaultHealthCheckInterval = time.Minute

type memberCheck struct {
	TestResult
	signature string
	survivor  bool
}

// Each registration gets its own probe window. A slow provider must not
// withdraw unrelated registrations when a replica starts.
func (s *Service) RevalidateRoutes(ctx context.Context, rows []db.ServerRecord, timeout time.Duration) error {
	for _, r := range rows {
		if err := s.revalidateRoute(ctx, r, timeout); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) revalidateRoute(ctx context.Context, r db.ServerRecord, timeout time.Duration) error {
	probes, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for attempt := 0; ; attempt++ {
		result := s.probeMembers(probes, r, timeout, true)
		if probes.Err() != nil && !result.StorageConflict {
			result = TestResult{Status: "failed", Code: stringPointer("validation_pending")}
			for _, m := range r.Members {
				check := MemberHealth{ID: m.ID}
				if m.Eligible() {
					check.Status, check.Code = result.Status, result.Code
				}
				result.Members = append(result.Members, check)
			}
		}
		_, err := s.persistTestResultAt(ctx, r, result, false)
		if !errors.Is(err, db.ErrServerChanged) {
			return err
		}
		// A rename or routine diagnostic can win the conditional update
		// without actually comparing the store. Check the current binding.
		previous := r
		r, err = s.store.ServerByID(ctx, r.ID)
		if errors.Is(err, db.ErrServerNotFound) || err == nil && len(r.EligibleEndpoints()) == 0 {
			return nil
		}
		if err != nil {
			return err
		}
		// Concurrent startups can publish the same checks in either order.
		if r.ConfigurationUpdatedAt.Equal(previous.ConfigurationUpdatedAt) && sameHealth(r, recordWithTestResult(previous, result, time.Now())) {
			return nil
		}
		if attempt != 0 {
			return ErrServerChanged
		}
	}
}

// Probe every member against the same starting state. A successful connection
// test cannot promote a route until its catalog agrees with the trusted store.
func (s *Service) ProbeHealth(ctx context.Context, r db.ServerRecord, timeout time.Duration) TestResult {
	if len(r.Members) == 0 {
		return s.probeEndpoint(ctx, r.ProviderID, r.Endpoint(), timeout)
	}
	return s.probeMembers(ctx, r, timeout, false)
}

func (s *Service) probeMembers(ctx context.Context, r db.ServerRecord, timeout time.Duration, restart bool) TestResult {
	checks := make([]memberCheck, len(r.Members))
	order := make([]int, len(r.Members))
	for i, m := range r.Members {
		order[i] = i
		checks[i].survivor = !restart && r.StorageConfirmed && m.Eligible()
	}
	// Persist in registration order, but let the least recently checked
	// members go first after a scheduled sweep runs out of time.
	if !restart && timeout > 0 {
		last := func(i int) time.Time {
			if at := r.Members[i].LastTestedAt; at != nil {
				return *at
			}
			return time.Time{}
		}
		slices.SortStableFunc(order, func(i, j int) int { return last(i).Compare(last(j)) })
	}
	compare := false
	for _, i := range order {
		var probe TestResult
		if ctx.Err() == nil {
			probe = s.probeEndpoint(ctx, r.ProviderID, r.Members[i], timeout)
		}
		if ctx.Err() != nil {
			// No catalog comparison can finish. The unchecked member keeps
			// returning peers pending while completed probes advance the order.
			return decideHealth(r, checks)
		}
		c := &checks[i]
		c.TestResult = probe
		if !c.survivor && c.Status == "passed" {
			compare = true
		}
	}
	var before *db.InventoryRevision
	if compare && r.StorageConfirmed {
		var err error
		before, err = s.catalogRevision(ctx, r)
		for _, i := range order {
			c := &checks[i]
			if c.Status != "passed" {
				continue
			}
			catalogErr := err
			if ctx.Err() == nil && catalogErr == nil {
				c.signature, catalogErr = s.memberCatalog(ctx, r.ProviderID, r.Members[i])
			}
			if ctx.Err() != nil {
				// The sweep deadline is not evidence of a transport loss.
				c.TestResult = TestResult{}
			} else if catalogErr != nil {
				c.TestResult = failedProbeResult(catalogErr)
			}
		}
	}
	result := decideHealth(r, checks)
	result.CatalogRevision = before
	return result
}

// Two catalogs can straddle an ordinary write to the same store. Only a
// comparison of installed peers can establish a persistent disagreement.
func (s *Service) catalogRevision(ctx context.Context, r db.ServerRecord) (*db.InventoryRevision, error) {
	if len(r.Members) < 2 {
		return nil, nil
	}
	revisions, err := s.store.InventoryRevisions(ctx, []uuid.UUID{r.ID})
	if err != nil {
		return nil, err
	}
	before, ok := revisions[r.ID]
	if !ok {
		return nil, ErrServerChanged
	}
	return &before, nil
}

func decideHealth(r db.ServerRecord, checks []memberCheck) TestResult {
	var result TestResult
	var reference, first string
	var disagreement, conflict, pending, survivor, deferredSurvivor, unchecked bool
	for _, c := range checks {
		unchecked = unchecked || c.Status == "" && c.Deferred == nil
		deferredSurvivor = deferredSurvivor || c.survivor && c.Status == ""
		if c.Deferred != nil && (result.Deferred == nil || c.Deferred.RetryAfter > result.Deferred.RetryAfter) {
			result.Deferred = c.Deferred
		}
		if c.Status != "passed" {
			pending = pending || !c.TransportLost
			continue
		}
		if first == "" {
			first = c.signature
		}
		disagreement = disagreement || first != c.signature
		if c.survivor {
			conflict = conflict || survivor && reference != c.signature
			reference, survivor = c.signature, true
		}
	}
	// Without a survivor every checked peer must agree. Neither arrival order
	// nor a larger serial can establish a new reference after disagreement.
	// A deferred or unchecked survivor supplies no reference for admitting
	// a returning peer. Its own diagnostic remains valid.
	result.StorageConflict = conflict || !survivor && !deferredSurvivor && (disagreement || r.StorageMismatch())
	canRecover := !unchecked && (survivor || !pending)
	for i, c := range checks {
		m := r.Members[i]
		switch {
		case c.Status == "":
			if r.StorageConfirmed && !c.survivor && m.Eligible() {
				c.Status, c.Code = "failed", stringPointer("validation_pending")
			}
		case result.StorageConflict || c.Status == "passed" && (survivor && c.signature != reference || !survivor && disagreement):
			c.Status, c.Code = "failed", stringPointer("storage_mismatch")
		case (!survivor || !canRecover || c.Status != "passed") && dereferenceString(m.LastTestCode) == "storage_mismatch":
			c.Status, c.Code = "failed", m.LastTestCode
		case c.Status == "passed" && (!r.StorageConfirmed || !c.survivor && !canRecover):
			c.Status, c.Code = "failed", stringPointer("validation_pending")
		}
		result.Members = append(result.Members, MemberHealth{ID: m.ID, Status: c.Status, Code: c.Code, TransportLost: c.TransportLost})
		if c.Status == "passed" {
			result.DaemonType, result.Version = c.DaemonType, c.Version
		}
	}
	if result.StorageConflict {
		result.Status, result.Code = "failed", stringPointer("storage_mismatch")
	} else {
		result.Status, result.Code = aggregateHealth(r, result.Members)
	}
	return result
}

func aggregateHealth(r db.ServerRecord, checks []MemberHealth) (string, *string) {
	if !r.StorageConfirmed {
		return "failed", stringPointer("storage_unconfirmed")
	}
	var code *string
	for i, m := range r.Members {
		status := dereferenceString(m.LastTestStatus)
		code = m.LastTestCode
		if len(checks) > 0 && checks[i].Status != "" {
			status, code = checks[i].Status, checks[i].Code
		}
		if !m.InvalidBinding && status == "passed" {
			return "passed", stringPointer("ok")
		}
	}
	return "failed", code
}

// A managed write can invalidate a comparison without invalidating a
// separate transport failure. Keep the prior standing of all other peers.
func transportLosses(record db.ServerRecord, lost []string) TestResult {
	checks := make([]memberCheck, len(record.Members))
	for i, m := range record.Members {
		checks[i].survivor = m.Eligible()
		if slices.Contains(lost, m.TargetKey) {
			checks[i].TestResult = TestResult{Status: "failed", Code: new("unavailable"), TransportLost: true}
		}
	}
	loss := decideHealth(record, checks)
	loss.DaemonType, loss.Version = record.DiscoveredDaemonType, record.DiscoveredVersion
	return loss
}

// A newer test or a configuration change always wins.
func (s *Service) PersistHealth(ctx context.Context, record db.ServerRecord, result TestResult) error {
	// A wholly deferred or interrupted sweep has no new diagnostic time.
	withdraw := record.StorageConfirmed && result.StorageConflict
	if len(result.Members) > 0 && !withdraw && !slices.ContainsFunc(result.Members, func(m MemberHealth) bool { return m.Status != "" }) {
		return nil
	}
	_, err := s.persistTestResultAt(ctx, record, result, false)
	if errors.Is(err, db.ErrServerChanged) {
		return nil
	}
	return err
}
