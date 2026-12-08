package requestcontext

import (
	"context"
	"time"
)

type (
	backgroundProbeKey struct{}
	backgroundWorkKey  struct{}
)

// WithBackgroundProbe specifies the execution budget after connector admission.
func WithBackgroundProbe(ctx context.Context, timeout time.Duration) context.Context {
	return context.WithValue(ctx, backgroundProbeKey{}, timeout)
}

func BackgroundProbeTimeout(ctx context.Context) time.Duration {
	timeout, _ := ctx.Value(backgroundProbeKey{}).(time.Duration)
	return timeout
}

// WithBackgroundWork marks non-interactive connector calls so runtimes bound
// background concurrency and keep foreground slots available.
func WithBackgroundWork(ctx context.Context) context.Context {
	return context.WithValue(ctx, backgroundWorkKey{}, true)
}

func IsBackgroundWork(ctx context.Context) bool {
	background, _ := ctx.Value(backgroundWorkKey{}).(bool)
	return background
}
