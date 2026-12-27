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

func TestCreationGuardAcrossAliases(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	first := registerForWork(t, p, uuid.NewString(), "store")
	alias := registerForWork(t, p, first.ProviderID, first.TargetKey)
	now, err := p.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, `INSERT INTO server_reports (server_id, revision, job_id, observed_at, completed_at, version, nonce, ciphertext)
		SELECT server_id, revision, 1, ?, ?, 1, ?, ? FROM server_work WHERE kind = 'inventory' AND server_id IN (?, ?)`, now.UnixMicro(), now.UnixMicro(), []byte{1}, []byte{2}, first.ID, alias.ID); err != nil {
		t.Fatal(err)
	}
	stamp := func(key string, wantPending bool) string {
		t.Helper()
		value, pending, err := p.ZoneState(ctx, alias.ID, key)
		if err != nil || pending != wantPending {
			t.Fatalf("edit barrier %v, want %v: %v", pending, wantPending, err)
		}
		return value
	}
	event := func() uuid.UUID { return startDNSEvent(t, p, first, "zone.create") }
	finish := func(context.Context) error { return nil }
	// No comparable apex. Discard both reports even on definite rejection.
	withDispatch(t, p, first, event(), db.CreateDispatch, "", func(locked context.Context, d db.DNSDispatch) error {
		for _, row := range []db.ServerRecord{first, alias} {
			view, err := p.ReadInventory(locked, row.EnvironmentID, nil, 0)
			if err != nil || len(view.Servers) != 1 || view.Servers[0].JobID != 0 {
				t.Fatalf("unscoped creation retained inventory: %v", err)
			}
		}
		if err := p.CheckDNSDispatch(locked, alias.ID, "one"); !errors.Is(err, db.ErrDispatchBusy) {
			t.Fatalf("unprotected alias: %v", err)
		}
		_, err := p.FinishDNSDispatch(locked, d, false, "", finish)
		return err
	})
	if stamp("one", false) != "" {
		t.Fatal("rejection left sibling editors invalid")
	}
	var scheduled int
	if err := p.ReserveServerWork(ctx, db.InventoryWork, first.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
		scheduled++
		return int64(scheduled), nil
	}); err != nil || scheduled != 2 {
		t.Fatalf("scheduled %d listings: %v", scheduled, err)
	}

	// A failed completion keeps the already committed store barrier. Expiry
	// must not allow a late result to restore old edit conditions.
	withDispatch(t, p, first, event(), db.CreateDispatch, "apex", func(locked context.Context, d db.DNSDispatch) error {
		fail := errors.New("audit unavailable")
		if _, err := p.FinishDNSDispatch(locked, d, false, "one", func(context.Context) error { return fail }); !errors.Is(err, fail) {
			t.Fatalf("finish: %v", err)
		}
		if err := p.CheckDNSDispatch(locked, alias.ID, "one"); !errors.Is(err, db.ErrDispatchBusy) {
			t.Fatalf("lost barrier: %v", err)
		}
		if _, err := p.Exec(locked, "UPDATE dns_dispatch_targets SET deadline = 0 WHERE id = ?", d.ID); err != nil {
			return err
		}
		if err := p.ExpireDNS(locked); err != nil {
			return err
		}
		return nil
	})
	prior := stamp("sibling", false)
	if prior == "" || stamp("one", false) != prior {
		t.Fatal("failed completion published a result")
	}
	withDispatch(t, p, first, event(), db.CreateDispatch, "apex", func(locked context.Context, d db.DNSDispatch) error {
		_, err := p.FinishDNSDispatch(locked, d, false, "one", finish)
		return err
	})
	if stamp("sibling", false) != prior || stamp("one", false) == prior {
		t.Fatal("creation failed to isolate reused ID")
	}
	withDispatch(t, p, first, event(), db.CreateDispatch, "apex", func(locked context.Context, d db.DNSDispatch) error {
		if _, err := p.Exec(locked, "UPDATE dns_dispatch_targets SET deadline = 0 WHERE id = ?", d.ID); err != nil {
			return err
		}
		if err := p.ExpireDNS(locked); err != nil {
			return err
		}
		_, err := p.FinishDNSDispatch(locked, d, false, "late", finish)
		return err
	})
	if stamp("sibling", false) == prior || stamp("late", false) != stamp("sibling", false) {
		t.Fatal("late creation altered markers after the sweep")
	}
}

func TestDeleteRequiresLiveReservation(t *testing.T) {
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	row := registerForWork(t, p, uuid.NewString(), "store")
	id := startDNSEvent(t, p, row, "zone.delete")
	withDispatch(t, p, row, id, db.DeleteDispatch, "one", func(ctx context.Context, d db.DNSDispatch) error {
		if _, err := p.Exec(ctx, "UPDATE dns_dispatch_targets SET deadline = 0 WHERE id = ?", id); err != nil {
			return err
		}
		if err := p.SendDNSDeletion(ctx, d); err == nil {
			t.Fatal("expired deletion authorized")
		}
		return nil
	})
}

func TestDNSDispatchCancelsAfterLockSessionLoss(t *testing.T) {
	url := db.PostgreSQLTestURL(t)
	for _, tc := range []struct {
		action string
		effect db.DispatchEffect
	}{{"zone.update", db.MembershipDispatch}, {"zone.delete", db.DeleteDispatch}} {
		t.Run(tc.action, func(t *testing.T) {
			first, peer := dbtest.Open(t, url, 4), dbtest.Open(t, url, 4)
			server := registerForWork(t, first, "lost-"+uuid.NewString(), uuid.NewString())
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

			id := startDNSEvent(t, first, server, tc.action)
			withDispatch(t, first, server, id, tc.effect, "one", func(ctx context.Context, x db.DNSDispatch) error {
				if tc.effect == db.DeleteDispatch {
					if err := first.SendDNSDeletion(ctx, x); err != nil {
						return err
					}
				}
				if _, err := first.Exec(ctx, "SET idle_session_timeout = '250ms'"); err != nil {
					return err
				}
				if err := write(ctx); !errors.Is(err, context.Canceled) || ctx.Err() == nil {
					t.Fatalf("provider call survived session loss: %v", err)
				}
				return nil
			})
			// A lost session cannot release the original deadline.
			if err := peer.CheckDNSDispatch(t.Context(), alias.ID, ""); !errors.Is(err, db.ErrDispatchBusy) {
				t.Fatalf("overlapping edit after session loss: %v", err)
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
			if _, err := peer.Exec(t.Context(), "UPDATE dns_dispatch_targets SET deadline = 0 WHERE id = ?", id); err != nil {
				t.Fatal(err)
			}
			next := startDNSEvent(t, peer, alias, "zone.update")
			withDispatch(t, peer, alias, next, db.MembershipDispatch, "one", func(ctx context.Context, x db.DNSDispatch) error {
				if err := write(ctx); err != nil {
					return err
				}
				_, err := peer.FinishDNSDispatch(ctx, x, false, "", func(context.Context) error { return nil })
				return err
			})
			if calls.Load() != 2 {
				t.Fatalf("expected one submission per edit, got %d", calls.Load())
			}
		})
	}
}

func sharedDispatchTarget(t *testing.T, p *db.Pool, row db.ServerRecord) db.ServerRecord {
	t.Helper()
	row.StorageConfirmed = true
	row.LastTestStatus, row.LastTestCode = new("passed"), new("ok")
	row.Members = []db.ServerEndpoint{row.Endpoint()}
	if err := p.Lock(t.Context(), func(ctx context.Context) error { return p.SaveMembers(ctx, row) }); err != nil {
		t.Fatal(err)
	}
	row, err := p.ServerByID(t.Context(), row.ID)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func TestDispatchDuringAliasHealthUpdate(t *testing.T) {
	url := db.PostgreSQLTestURL(t)
	p := dbtest.Open(t, url, 4)
	first := registerForWork(t, p, uuid.NewString(), "shared")
	target := registerForWork(t, p, first.ProviderID, first.TargetKey)
	if first.ID.String() > target.ID.String() {
		first, target = target, first
	}
	target = sharedDispatchTarget(t, p, target)
	event := startDNSEvent(t, p, target, "rrset.replace")

	// Pause health publication on its first alias until dispatch is waiting.
	// Taking the target route out of order would now deadlock both operations.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT id FROM servers WHERE id = ? FOR NO KEY UPDATE", first.ID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	health := make(chan error, 1)
	go func() {
		defer func() { _ = tx.Rollback(ctx) }()
		if err := waitForBlockedPeer(ctx, tx); err != nil {
			health <- err
			return
		}
		_, err := p.UpdateServerDiagnostics(db.WithTransaction(ctx, tx), target, db.ServerDiagnosticsRevision{
			UpdatedAt: target.UpdatedAt, ConfigurationUpdatedAt: target.ConfigurationUpdatedAt,
		})
		if err == nil {
			err = tx.Commit(ctx)
		}
		health <- err
	}()
	dispatch := tryDispatch(t, p, target, event, db.CountDispatch, "one", func(context.Context, db.DNSDispatch) error { return nil })
	if err := <-health; err != nil || dispatch != nil {
		t.Fatalf("concurrent health update: %v, DNS dispatch: %v", err, dispatch)
	}
}

func TestDeleteRechecksSharedRouteAfterGrantCleanup(t *testing.T) {
	ctx := t.Context()
	p, peer := replicaPools(t)
	row := sharedDispatchTarget(t, p, registerForWork(t, p, uuid.NewString(), "shared"))
	id := startDNSEvent(t, p, row, "zone.delete")
	withDispatch(t, p, row, id, db.DeleteDispatch, "one", func(locked context.Context, x db.DNSDispatch) error {
		// A health worker disqualifies the selected member during grant cleanup.
		row.Members[0].RouteRevision++
		row.Members[0].LastTestStatus, row.LastTestStatus = new("failed"), new("failed")
		row.Members[0].LastTestCode, row.LastTestCode = new("unavailable"), new("unavailable")
		if _, err := peer.UpdateServerDiagnostics(ctx, row, db.ServerDiagnosticsRevision{UpdatedAt: row.UpdatedAt, ConfigurationUpdatedAt: row.ConfigurationUpdatedAt}); err != nil {
			return err
		}
		if err := p.SendDNSDeletion(locked, x); !errors.Is(err, db.ErrServerChanged) {
			t.Fatalf("delete through excluded endpoint: %v", err)
		}
		row.Members[0].LastTestStatus, row.LastTestStatus = new("passed"), new("passed")
		row.Members[0].LastTestCode, row.LastTestCode = new("ok"), new("ok")
		if _, err := peer.UpdateServerDiagnostics(ctx, row, db.ServerDiagnosticsRevision{UpdatedAt: row.UpdatedAt, ConfigurationUpdatedAt: row.ConfigurationUpdatedAt}); err != nil {
			return err
		}
		if err := p.SendDNSDeletion(locked, x); !errors.Is(err, db.ErrServerChanged) {
			t.Fatalf("preflight survived exclusion and readmission: %v", err)
		}
		_, err := p.FinishDNSDispatch(locked, x, false, "", func(context.Context) error { return nil })
		return err
	})
}

func TestUncertainDeleteBlocksRetirementAndRebinding(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	server := registerForWork(t, p, "reconnect", uuid.NewString())
	fresh := registerForWork(t, p, server.ProviderID, server.TargetKey)
	id := startDNSEvent(t, p, server, "zone.delete")
	withDispatch(t, p, server, id, db.DeleteDispatch, "one", func(ctx context.Context, x db.DNSDispatch) error {
		if err := p.SendDNSDeletion(ctx, x); err != nil {
			return err
		}
		if err := p.SendDNSDeletion(ctx, x); err == nil {
			t.Fatal("repeat delete authorized")
		}
		_, err := p.FinishDNSDispatch(ctx, x, true, "", func(context.Context) error { return nil })
		return err
	})
	if err := p.DeleteServer(ctx, server.EnvironmentID, server.ID); !errors.Is(err, db.ErrDispatchBusy) {
		t.Fatalf("retirement bypassed a pending delete: %v", err)
	}
	if err := p.UpdateServerBindings(ctx, map[uuid.UUID]db.ServerBinding{fresh.ID: {ExpectedTargetKey: fresh.TargetKey, Invalid: true}}); !errors.Is(err, db.ErrDispatchBusy) {
		t.Fatalf("startup rebinding bypassed a pending delete: %v", err)
	}
	for _, expired := range []bool{false, true} {
		if expired {
			if _, err := p.Exec(ctx, "UPDATE dns_dispatch_targets SET deadline = 0 WHERE id = ?", id); err != nil {
				t.Fatal(err)
			}
			if err := p.DeleteServer(ctx, server.EnvironmentID, server.ID); err != nil {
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

func TestRecordDispatchPreservesCatalogAndProtectsOnlyOverlappingWrites(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	first := registerForWork(t, p, "census-edits", uuid.NewString())
	alias := registerForWork(t, p, first.ProviderID, first.TargetKey)
	event := startDNSEvent(t, p, first, "record.update")
	withDispatch(t, p, first, event, db.CountDispatch, "one", func(ctx context.Context, x db.DNSDispatch) error {
		_, err := p.FinishDNSDispatch(ctx, x, true, "", func(context.Context) error { return nil })
		return err
	})
	for _, key := range []string{"", "one"} {
		if err := p.CheckDNSDispatch(ctx, alias.ID, key); !errors.Is(err, db.ErrDispatchBusy) {
			t.Fatalf("preflight admitted %q during an uncertain write: %v", key, err)
		}
		effect, action := db.CountDispatch, "record.update"
		if key == "" {
			effect, action = db.CreateDispatch, "zone.create"
		}
		next := startDNSEvent(t, p, alias, action)
		err := tryDispatch(t, p, alias, next, effect, key, func(context.Context, db.DNSDispatch) error {
			t.Fatal("guard admitted a conflicting write")
			return nil
		})
		if !errors.Is(err, db.ErrDispatchBusy) {
			t.Fatalf("guard for %q: %v", key, err)
		}
	}
	jobs := map[uuid.UUID]int64{}
	if err := p.ReserveServerWork(ctx, db.InventoryWork, first.ProviderID, func(_ context.Context, id uuid.UUID, _ int64) (int64, error) {
		jobs[id] = int64(len(jobs) + 1)
		return jobs[id], nil
	}); err != nil || len(jobs) != 2 {
		t.Fatalf("dispatch blocked catalog reservations: %v, %v", jobs, err)
	}
	a, ok, err := p.ClaimServerWork(ctx, alias.ID, db.InventoryWork, jobs[alias.ID])
	if err != nil || !ok || a.Revision != 2 {
		t.Fatalf("alias claim: %+v, %v", a, err)
	}
	if keys, err := p.InventoryBusyKeys(ctx, alias.ID); err != nil || len(keys) != 1 || keys[0] != "one" {
		t.Fatalf("record dispatch affected other counts: %v, %v", keys, err)
	}
	if err := p.CheckDNSDispatch(ctx, alias.ID, "two"); err != nil {
		t.Fatal(err)
	}
	second := startDNSEvent(t, p, alias, "record.update")
	withDispatch(t, p, alias, second, db.CountDispatch, "two", func(ctx context.Context, x db.DNSDispatch) error {
		_, err := p.FinishDNSDispatch(ctx, x, false, "", func(context.Context) error { return nil })
		return err
	})
	if owned, err := p.RenewServerWork(ctx, a); err != nil || !owned {
		t.Fatalf("lost catalog ownership: %v %v", owned, err)
	}
	if _, err := p.Exec(ctx, "UPDATE dns_dispatch_targets SET deadline = 0 WHERE id = ?", event); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckDNSDispatch(ctx, alias.ID, "one"); err != nil {
		t.Fatal(err)
	}
	if keys, err := p.InventoryBusyKeys(ctx, alias.ID); err != nil || len(keys) != 0 {
		t.Fatalf("quiet detail: %v, %v", keys, err)
	}
	// The encoding step races a third edit. The catalog can publish once,
	// but the counts remain stale without accelerating the next walk.
	third := startDNSEvent(t, p, first, "record.update")
	withDispatch(t, p, first, third, db.CountDispatch, "one", func(ctx context.Context, x db.DNSDispatch) error {
		_, err := p.FinishDNSDispatch(ctx, x, false, "", func(context.Context) error { return nil })
		return err
	})
	if err := p.CompleteServerWork(ctx, a, 5*time.Minute, false, func(ctx context.Context) error {
		return p.SaveInventoryCounts(ctx, inventoryReport(a))
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := p.ReadInventory(ctx, alias.EnvironmentID, nil, 0)
	if err != nil || len(rows.Servers) != 1 || rows.Servers[0].JobID != a.JobID || !rows.Servers[0].CountsPending() {
		t.Fatalf("missing catalog or stale counts: %v", err)
	}
	var due int64
	err = p.QueryRow(ctx, "SELECT due_at FROM server_work WHERE server_id=? AND kind='inventory'", alias.ID).Scan(&due)
	if err != nil || due < a.StartedAt+(5*time.Minute).Microseconds() || rows.Servers[0].RefreshPending {
		t.Fatalf("edit accelerated inventory, due=%d: %v", due, err)
	}

	// Signing may change published DNSKEY records even without a serial.
	sign := startDNSEvent(t, p, first, "dnssec.update")
	withDispatch(t, p, first, sign, db.SigningDispatch, "signed", func(ctx context.Context, x db.DNSDispatch) error {
		_, err := p.FinishDNSDispatch(ctx, x, false, "", func(context.Context) error { return nil })
		return err
	})
	rows, err = p.ReadInventory(ctx, alias.EnvironmentID, nil, 0)
	if err != nil || len(rows.Servers) != 1 {
		t.Fatalf("read signing change: %v", err)
	}
	if mark := rows.Servers[0].Marks["signed"]; mark.Revision == 0 || !mark.Signing || mark.Withdrawn {
		t.Fatal("signing must invalidate status and counts without losing membership")
	}
}
