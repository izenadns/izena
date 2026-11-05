package requestcontext

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestCleanupSurvivesCancellationWithoutExtendingResponseDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		ctx, cancel := WithDeadline(context.Background(), started.Add(4*time.Second), started.Add(time.Second))
		<-ctx.Done()
		cancel()
		cleanup, cancelCleanup := Cleanup(ctx, 5*time.Second)
		defer cancelCleanup()
		if cleanup.Err() != nil {
			t.Fatal("work cancellation prevented cleanup")
		}
		time.Sleep(2 * time.Second)
		// A nested adapter cleanup cannot restart either the response budget or
		// the tighter local limit already chosen by its application caller.
		nested, cancelNested := Cleanup(cleanup, 5*time.Second)
		defer cancelNested()
		<-nested.Done()
		if time.Since(started) != 4*time.Second {
			t.Fatalf("cleanup lasted %v; want original response deadline", time.Since(started))
		}
	})
}

func TestBackgroundCleanupRetainsLocalLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		started := time.Now()
		cleanup, cancelCleanup := Cleanup(ctx, 2*time.Second)
		defer cancelCleanup()
		time.Sleep(time.Second)
		nested, cancelNested := Cleanup(cleanup, 5*time.Second)
		defer cancelNested()
		<-nested.Done()
		if time.Since(started) != 2*time.Second {
			t.Fatalf("background cleanup lasted %v; want its local limit", time.Since(started))
		}
	})
}
