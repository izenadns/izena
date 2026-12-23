package connector

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/providerlimit"
)

type testBudget struct {
	start    time.Time
	delay    time.Duration
	refill   time.Duration
	latency  time.Duration
	attempts int
	err      error
	key      string
}

func (b *testBudget) ProviderDelay(_ context.Context, key string, interval time.Duration, burst int) (time.Duration, bool, error) {
	if b.key != "" && key != b.key {
		return 0, false, nil
	}
	if !b.start.IsZero() && b.attempts >= burst {
		// In the burst test all initial credits are spent at the same instant.
		available := b.start.Add(time.Duration(b.attempts-burst+1) * interval)
		return max(0, time.Until(available)), false, nil
	}
	if b.refill > 0 {
		delay := b.refill
		b.refill = 0
		return delay, false, nil
	}
	return b.delay, b.delay > 0, nil
}
func (b *testBudget) AdmitProvider(ctx context.Context, key string, interval time.Duration, burst int) (time.Duration, bool, error) {
	if wait, blocked, err := b.ProviderDelay(ctx, key, interval, burst); wait > 0 {
		return wait, blocked, err
	}
	time.Sleep(b.latency)
	b.attempts++
	b.key = key
	return 0, false, b.err
}
func (b *testBudget) BlockProvider(_ context.Context, key string, delay time.Duration, until time.Time) (time.Duration, error) {
	b.key = key
	b.delay = delay
	return delay, nil
}

func TestMutationSharesRefillsWithReaders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		budget := &testBudget{start: time.Now()}
		c := httpConnection{interval: time.Second / 3, burst: 12, options: HTTPOptions{Admission: budget}}
		reader := context.WithValue(t.Context(), callKey{}, &invocation{request: abi.Request{Operation: abi.GetRRset}})
		for range c.burst - 1 {
			if err := c.waitForCredit(reader, true); err != nil {
				t.Fatal(err)
			}
		}
		short, cancel := context.WithTimeout(reader, 100*time.Millisecond)
		defer cancel()
		locked := locking.WithMutationLock(t.Context())
		write := context.WithValue(locked, callKey{}, &invocation{request: abi.Request{Operation: abi.ReplaceRRset}})
		for _, spend := range []bool{false, true} {
			var deferred *providerlimit.Deferred
			if err := c.waitForCredit(short, spend); !errors.As(err, &deferred) {
				t.Fatalf("probe competed for the last credit (spend=%t): %v", spend, err)
			}
			if err := c.waitForCredit(write, spend); err != nil || time.Since(budget.start) != 0 {
				t.Fatalf("write lost its credit (spend=%t): %v", spend, err)
			}
		}

		// The write emptied the bucket. A reader takes one of the two
		// replenished credits between readback preflight and dispatch.
		read := context.WithValue(locked, callKey{}, &invocation{request: abi.Request{Operation: abi.GetRRset}})
		if err := c.waitForCredit(read, false); err != nil || time.Since(budget.start) != 2*c.interval {
			t.Fatalf("readback did not share a refill: %v, %v", time.Since(budget.start), err)
		}
		if err := c.waitForCredit(reader, true); err != nil {
			t.Fatal(err)
		}
		urgent, stop := context.WithTimeout(read, 100*time.Millisecond)
		defer stop()
		if err := c.waitForCredit(urgent, false); err != nil {
			t.Fatalf("readback yielded past its deadline: %v", err)
		}
		if err := c.waitForCredit(read, true); err != nil {
			t.Fatalf("readback failed to spend its credit: %v", err)
		}
		if budget.attempts != c.burst+2 || time.Since(budget.start) != 2*c.interval {
			t.Fatalf("spent %d credits in %v", budget.attempts, time.Since(budget.start))
		}
	})
}

func TestMutationAdmissionCountsPreflightAndLateDebit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		call := &invocation{request: abi.Request{Operation: abi.DeleteRRset}}
		ctx := context.WithValue(locking.WithMutationLock(t.Context()), callKey{}, call)
		budget := &testBudget{refill: 600 * time.Millisecond, latency: 500 * time.Millisecond}
		c := httpConnection{interval: 100 * time.Millisecond, options: HTTPOptions{Admission: budget}}
		if err := c.waitForCredit(ctx, false); err != nil {
			t.Fatal(err)
		}
		var deferred *providerlimit.Deferred
		if err := c.waitForCredit(ctx, true); !errors.As(err, &deferred) || budget.attempts != 1 {
			t.Fatalf("late successful debit was not deferred: %v", err)
		}
	})
}

func TestLockedAdmissionAllowsOrdinaryRefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		budget := &testBudget{refill: time.Second}
		c := httpConnection{interval: time.Second, burst: 1, options: HTTPOptions{Admission: budget}}
		ctx := locking.WithMutationLock(t.Context())
		if err := c.waitForCredit(ctx, false); err != nil {
			t.Fatalf("readback rejected at one credit per second: %v", err)
		}
		short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		budget.refill = time.Second
		if err := c.waitForCredit(short, false); err == nil {
			t.Fatal("admission outlived its parent deadline")
		}

		// A single invocation may need two reads and a write, starting
		// with an empty bucket after the live comparison.
		call := &invocation{request: abi.Request{Operation: abi.ReplaceRRset}}
		ctx = context.WithValue(ctx, callKey{}, call)
		budget.latency = 10 * time.Millisecond
		for range 3 {
			budget.refill = time.Second
			if err := c.waitForCredit(ctx, true); err != nil {
				t.Fatalf("refill after %d debits: %v", budget.attempts, err)
			}
		}
		if budget.attempts != 3 {
			t.Fatalf("debits = %d", budget.attempts)
		}
	})
}

func TestAbsoluteRetryAfterPreservesProviderClock(t *testing.T) {
	deadline := time.Unix(1700000000, 0).UTC()
	if delay, until := retryAfter(deadline.Format(http.TimeFormat)); delay != 0 || !until.Equal(deadline) {
		t.Fatalf("HTTP date converted to a local delay: %v %v", delay, until)
	}
}

func TestProviderThrottlingStopsBeforeDispatchAndPreservesFeedback(t *testing.T) {
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Retry-After", "45")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer upstream.Close()
	provider := startedFixture(t)
	budget := &testBudget{err: errors.New("admission store unavailable")}
	provider.pool.options.Admission = budget
	client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": upstream.URL + "/one"}})
	if err != nil {
		t.Fatal(err)
	}
	var deferred *providerlimit.Deferred
	write := func() error {
		return client.(connector.IndividualRecordOperations).DeleteRecord(t.Context(), "zone", "rec")
	}
	if err := write(); !errors.As(err, &deferred) || deferred.Upstream || requests.Load() != 0 {
		t.Fatalf("denied write: %v, sent %d", err, requests.Load())
	}
	budget.err = nil
	if err := write(); !errors.As(err, &deferred) || !deferred.Upstream || deferred.RetryAfter != 45*time.Second || budget.key != "fixture "+upstream.URL {
		t.Fatalf("throttle: %v, saved %v", err, budget.delay)
	}
	alias, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": upstream.URL + "/two"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alias.Probe(t.Context()); !errors.As(err, &deferred) || deferred.Upstream || budget.attempts != 2 || requests.Load() != 1 {
		t.Fatalf("cooldown: %v, sent %d", err, requests.Load())
	}
}

func TestDeletionWaitsForRefillBeforeGrantCleanup(t *testing.T) {
	budget := &testBudget{refill: time.Millisecond}
	client := wasmClient{transport: &httpConnection{options: HTTPOptions{Admission: budget}}}
	if err := client.CheckProvider(t.Context()); err != nil || budget.attempts != 0 || budget.refill > 0 {
		t.Fatalf("preflight failed or spent a credit: %v", err)
	}
	budget.delay = time.Minute
	var deferred *providerlimit.Deferred
	if err := client.CheckProvider(t.Context()); !errors.As(err, &deferred) || deferred.RetryAfter != time.Minute {
		t.Fatalf("ignored cooldown: %v", err)
	}
}
