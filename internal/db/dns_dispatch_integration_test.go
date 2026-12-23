//go:build integration

package db_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestZoneMutationInventoryAcrossAliases(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	for _, next := range []string{"rejected", "applied", "uncertain", "sweep", "edit"} {
		t.Run(next, func(t *testing.T) {
			first := registerForWork(t, p, "test-"+next, uuid.NewString())
			alias := registerForWork(t, p, first.ProviderID, first.TargetKey)
			check := func(generation int64, pending bool) {
				t.Helper()
				states, err := p.InventoryRevisions(ctx, []uuid.UUID{first.ID, alias.ID})
				if err != nil || len(states) != 2 {
					t.Fatalf("inventory revisions: %v", err)
				}
				for _, state := range states {
					if state.Generation != generation || state.Suppressed != pending {
						t.Fatalf("generation %d, pending %t", state.Generation, state.Suppressed)
					}
				}
			}
			// Simulate a published report whose next periodic read is still far away.
			if _, err := p.Exec(ctx, "UPDATE server_work SET due_at = ? WHERE server_id IN (?, ?)", time.Now().Add(time.Hour).UnixMicro(), first.ID, alias.ID); err != nil {
				t.Fatal(err)
			}
			now, err := p.DatabaseTime(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.Exec(ctx, `INSERT INTO server_reports (server_id, generation, job_id, observed_at, completed_at, version, nonce, ciphertext)
				SELECT server_id, generation, 1, ?, ?, 1, ?, ? FROM server_work WHERE kind = 'inventory' AND server_id IN (?, ?)`, now.UnixMicro(), now.UnixMicro(), []byte{1}, []byte{2}, first.ID, alias.ID); err != nil {
				t.Fatal(err)
			}
			visible := func(wantJob int64) {
				t.Helper()
				for _, row := range []db.ServerRecord{first, alias} {
					view, err := p.ReadCensus(ctx, row.EnvironmentID, nil, 0)
					if err != nil || len(view.Servers) != 1 || view.Servers[0].JobID != wantJob || view.Servers[0].Pending {
						t.Fatalf("expected inventory job %d for %s: %v", wantJob, row.ID, err)
					}
				}
			}
			sweep := func(want int) {
				t.Helper()
				var scheduled int
				err := p.ReserveServerWork(ctx, db.InventoryWork, first.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
					scheduled++
					return int64(scheduled), nil
				})
				if err != nil || scheduled != want {
					t.Fatalf("scheduled %d, want %d: %v", scheduled, want, err)
				}
			}
			visible(1)
			id := startDNSAudit(t, p, first, "zone.update")
			outcome, finished := map[string]db.DispatchOutcome{
				"rejected": db.DispatchRejected, "applied": db.DispatchApplied, "uncertain": db.DispatchUncertain,
			}[next]
			withDNSMutation(t, p, first, id, db.InventoryDispatch, func(locked context.Context) error {
				visible(0)
				reports, err := p.ReadGrantReports(ctx, first.EnvironmentID, []uuid.UUID{first.ID})
				if err != nil || len(reports) != 1 || reports[0].JobID != 1 {
					t.Fatal("grant check lost the temporarily hidden report")
				}
				if !finished {
					return nil // worker exits before recording a result
				}
				return p.FinishDNSDispatch(locked, id, outcome, func(context.Context) error { return nil })
			})
			if finished {
				if outcome == db.DispatchRejected {
					visible(1)
					sweep(0)
				} else {
					visible(0)
				}
				return
			}
			abandoned := id
			check(1, true)
			sweep(0)
			switch next {
			case "sweep":
				if _, err := p.Exec(ctx, "UPDATE server_work SET lease_until = 0 WHERE mutation_id = ?", abandoned); err != nil {
					t.Fatal(err)
				}
			case "edit":
				// Even a new rejection must not make the pre-crash report eligible.
				newID := startDNSAudit(t, p, alias, "zone.update")
				withDNSMutation(t, p, alias, newID, db.InventoryDispatch, func(ctx context.Context) error {
					check(2, true)
					// Late cleanup cannot clear the new marker.
					if err := p.FinishDNSDispatch(ctx, abandoned, db.DispatchUncertain, func(context.Context) error { return nil }); err != nil {
						return err
					}
					check(2, true)
					return p.FinishDNSDispatch(ctx, newID, db.DispatchRejected, func(context.Context) error { return nil })
				})
				check(2, true)
				sweep(0)
			}
			if _, err := p.Exec(ctx, "UPDATE dns_dispatch_targets SET deadline = 0 WHERE id = ?", abandoned); err != nil {
				t.Fatal(err)
			}
			sweep(2)
			check(2, false)
			visible(0)
			sweep(0)
			// A second worker may exit before publishing the replacement.
			if _, err := p.Exec(ctx, "UPDATE server_work SET lease_until = 0 WHERE server_id IN (?, ?)", first.ID, alias.ID); err != nil {
				t.Fatal(err)
			}
			sweep(2)
		})
	}
}

func TestDNSDispatchCancelsAfterLockSessionLoss(t *testing.T) {
	url := db.PostgreSQLTestURL(t)
	first, peer := dbtest.Open(t, url, 4), dbtest.Open(t, url, 4)
	server := registerForWork(t, first, "lost-session", uuid.NewString())
	alias := registerForWork(t, first, server.ProviderID, server.TargetKey)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			<-r.Context().Done()
		}
	}))
	defer upstream.Close()
	write := func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstream.URL, nil)
		if err != nil {
			return err
		}
		res, err := upstream.Client().Do(req)
		if err != nil {
			return err
		}
		return res.Body.Close()
	}

	id := startDNSAudit(t, first, server, "zone.update")
	withDNSMutation(t, first, server, id, db.InventoryDispatch, func(ctx context.Context) error {
		if _, err := first.Exec(ctx, "SET idle_session_timeout = '250ms'"); err != nil {
			return err
		}
		if err := write(ctx); !errors.Is(err, context.Canceled) || ctx.Err() == nil {
			t.Fatalf("provider call survived session loss: %v", err)
		}
		return nil
	})
	// A separate authorized edit through another registration can proceed.
	next := startDNSAudit(t, peer, alias, "zone.update")
	withDNSMutation(t, peer, alias, next, db.InventoryDispatch, func(ctx context.Context) error {
		if err := write(ctx); err != nil {
			return err
		}
		return peer.FinishDNSDispatch(ctx, next, db.DispatchApplied, func(context.Context) error { return nil })
	})
	if calls.Load() != 2 {
		t.Fatalf("expected one submission per edit, got %d", calls.Load())
	}
	if err := peer.DeleteServer(t.Context(), server.EnvironmentID, server.ID); err != nil {
		t.Fatal(err)
	}
	registerForWork(t, peer, alias.ProviderID, alias.TargetKey)
	if _, err := peer.UpdateServerDiagnostics(t.Context(), alias, db.ServerDiagnosticsRevision{ConfigurationUpdatedAt: alias.ConfigurationUpdatedAt}); err != nil {
		t.Fatal(err)
	}
	other := registerForWork(t, peer, server.ProviderID, uuid.NewString())
	var visits int
	err := peer.ReserveServerWork(t.Context(), db.InventoryWork, server.ProviderID, func(_ context.Context, id uuid.UUID, _ int64) (int64, error) {
		if id != other.ID {
			t.Fatal("inventory ran before the interrupted dispatch deadline")
		}
		visits++
		return 1, nil
	})
	if err != nil || visits != 1 {
		t.Fatalf("unrelated inventory visits = %d, %v", visits, err)
	}
}

func TestUncertainDeleteSurvivesReconnection(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	server := registerForWork(t, p, "reconnect", uuid.NewString())
	id := startDNSAudit(t, p, server, "zone.delete")
	withDNSMutation(t, p, server, id, db.DeleteDispatch, func(ctx context.Context) error {
		if err := p.SendDNSDeletion(ctx, id); err != nil {
			return err
		}
		return p.FinishDNSDispatch(ctx, id, db.DispatchUncertain, func(context.Context) error { return nil })
	})
	if err := p.DeleteServer(ctx, server.EnvironmentID, server.ID); err != nil {
		t.Fatal(err)
	}
	fresh := registerForWork(t, p, server.ProviderID, server.TargetKey)
	for _, expired := range []bool{false, true} {
		if expired {
			if _, err := p.Exec(ctx, "UPDATE dns_dispatch_targets SET deadline = 0 WHERE id = ?", id); err != nil {
				t.Fatal(err)
			}
		}
		states, err := p.InventoryRevisions(ctx, []uuid.UUID{fresh.ID})
		if err != nil || len(states) != 1 || states[fresh.ID].Suppressed == expired {
			t.Fatalf("inventory revision after reconnect (expired=%t): %v, %v", expired, states, err)
		}
		pending, err := p.PendingZoneDeletions(ctx, []uuid.UUID{fresh.ID})
		want := db.PendingZone{ServerID: fresh.ID, ZoneID: "example.test."}
		if err != nil || (expired && len(pending) != 0) || (!expired && (len(pending) != 1 || pending[0] != want)) {
			t.Fatalf("pending deletions after reconnect (expired=%t): %v, %v", expired, pending, err)
		}
		scheduled := false
		err = p.ReserveServerWork(ctx, db.InventoryWork, fresh.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
			scheduled = true
			return 1, nil
		})
		if err != nil || scheduled != expired {
			t.Fatalf("inventory after reconnect (expired=%t): %t, %v", expired, scheduled, err)
		}
	}
	if err := p.ExpireDNS(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := p.QueryRow(ctx, "SELECT COUNT(*) FROM dns_dispatch_targets WHERE id = ?", id).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired target still present: %d, %v", count, err)
	}
}
