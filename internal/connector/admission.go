package connector

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"

	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/providerlimit"
)

// CheckProvider waits for ordinary refill before zone deletion removes grants.
// The metadata read may just have spent the last available credit.
func (c *wasmClient) CheckProvider(ctx context.Context) error {
	return c.transport.waitForCredit(ctx, false)
}

// Check capacity before taking a Wasm slot. Only the validated request
// immediately before HTTP dispatch can actually spend the credit.
func (c *httpConnection) waitForCredit(ctx context.Context, spend bool) error {
	if c.options.Admission == nil {
		return nil
	}
	check := c.options.Admission.ProviderDelay
	if spend {
		check = c.options.Admission.AdmitProvider
	}
	budget := 3 * time.Second
	locked := locking.MutationLockHeld(ctx)
	call, _ := ctx.Value(callKey{}).(*invocation)
	writing := call != nil && canMutate(call.request.Operation) && !call.wrote
	if locked {
		// Include one scheduling and SQL allowance so the deadline doesn't
		// expire at the exact instant the last credit becomes available.
		const refillSlack = 100 * time.Millisecond
		budget = max(time.Second, c.interval+refillSlack)
		// Share one allowance across preflight and all checks up to the
		// write. Allow ordinary refill even on a one-request/second origin.
		if writing {
			budget = max(budget, (maxHTTPCalls-1)*c.interval+refillSlack) - call.waited
			start := time.Now()
			defer func() { call.waited += time.Since(start) }()
		}
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	deadline, _ := ctx.Deadline()
	// Leave one burst credit for a mutation without increasing the shared
	// limit. Between writes, a locked read can wait for two credits once,
	// giving another reader a turn before we take a Wasm slot.
	burst := c.burst
	if !locked || (!spend && call != nil && !writing && time.Until(deadline) > 2*c.interval) {
		burst = max(1, burst-1)
	}
	for {
		wait, blocked, err := check(ctx, c.bucket, c.interval, burst)
		if err != nil || ctx.Err() != nil || time.Until(deadline) <= 0 {
			return &providerlimit.Deferred{RetryAfter: time.Second}
		}
		if wait == 0 {
			return nil
		}
		if blocked || wait >= time.Until(deadline) {
			return &providerlimit.Deferred{RetryAfter: wait}
		}
		select {
		case <-ctx.Done():
			return &providerlimit.Deferred{RetryAfter: wait}
		case <-time.After(wait):
			if locked {
				burst = c.burst
			}
		}
	}
}

func (c *httpConnection) throttle(ctx context.Context, headers http.Header) error {
	delay, until := retryAfter(headers.Get("Retry-After"))
	// Preserve feedback even if the request is cancelled while reading headers.
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	remaining, err := c.options.Admission.BlockProvider(persist, c.bucket, delay, until)
	if err != nil {
		slog.WarnContext(ctx, "could not save provider cooldown", "provider", c.provider)
		remaining = max(time.Second, delay, time.Until(until))
	}
	return &providerlimit.Deferred{RetryAfter: remaining, Upstream: true}
}

func retryAfter(raw string) (time.Duration, time.Time) {
	if seconds, err := strconv.ParseUint(raw, 10, 32); err == nil {
		return time.Duration(max(1, seconds)) * time.Second, time.Time{}
	}
	if deadline, err := http.ParseTime(raw); err == nil {
		return 0, deadline
	}
	return 5*time.Second + time.Duration(rand.IntN(5000))*time.Millisecond, time.Time{} //nolint:gosec // retry jitter
}

func (call *invocation) deferRequest(err error, write bool) {
	var deferred *providerlimit.Deferred
	if !errors.As(err, &deferred) {
		return
	}
	call.deferred = deferred
	// A 429 on the write itself is a definite rejection. A throttle on
	// a subsequent read cannot tell us whether the earlier write succeeded.
	if write {
		call.wrote = false
	}
}
