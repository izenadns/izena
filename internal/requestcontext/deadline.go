// Package requestcontext carries the response deadline across application and
// adapter boundaries, including cleanup which must survive caller cancellation.
package requestcontext

import (
	"context"
	"time"
)

type responseDeadlineKey struct{}

// WithDeadline reserves the interval between workDeadline and responseDeadline
// for cleanup and response encoding. An earlier parent deadline still limits work.
func WithDeadline(ctx context.Context, responseDeadline, workDeadline time.Time) (context.Context, context.CancelFunc) {
	ctx = context.WithValue(ctx, responseDeadlineKey{}, responseDeadline)
	return context.WithDeadline(ctx, workDeadline)
}

// Cleanup detaches caller cancellation while retaining request values and the
// original response deadline. Background callers retain their local time limit.
func Cleanup(ctx context.Context, localMax time.Duration) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(localMax)
	if responseDeadline, ok := ctx.Value(responseDeadlineKey{}).(time.Time); ok && responseDeadline.Before(deadline) {
		deadline = responseDeadline
	}
	// Carry this narrower limit into nested cleanup rather than allowing a
	// second cleanup step to restart its local allowance.
	base := context.WithValue(context.WithoutCancel(ctx), responseDeadlineKey{}, deadline)
	return context.WithDeadline(base, deadline)
}
