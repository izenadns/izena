package requestcontext

import (
	"context"
	"time"
)

type backgroundProbeKey struct{}

// WithBackgroundProbe specifies the execution budget after connector admission.
func WithBackgroundProbe(ctx context.Context, timeout time.Duration) context.Context {
	return context.WithValue(ctx, backgroundProbeKey{}, timeout)
}

func BackgroundProbeTimeout(ctx context.Context) time.Duration {
	timeout, _ := ctx.Value(backgroundProbeKey{}).(time.Duration)
	return timeout
}
