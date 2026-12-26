package requestcontext

import (
	"context"
	"sync/atomic"
	"time"
)

type (
	backgroundProbeKey struct{}
	backgroundWorkKey  struct{}
	cacheAdmissionKey  struct{}
	sharedRouteKey     struct{}
	zoneFeaturesKey    struct{}
)

// Only cacheable zone reads may reuse endpoint capability flags.
func WithZoneFeatures(ctx context.Context, revision string) context.Context {
	return context.WithValue(ctx, zoneFeaturesKey{}, revision)
}

func ZoneFeaturesRevision(ctx context.Context) string {
	revision, _ := ctx.Value(zoneFeaturesKey{}).(string)
	return revision
}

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

// WithCacheAdmission binds a short membership check to one background
// cache call. The HTTP host runs it after all controlled capacity waits.
func WithCacheAdmission(ctx context.Context, check func(context.Context) error) context.Context {
	return context.WithValue(ctx, cacheAdmissionKey{}, check)
}

func AdmitCache(ctx context.Context) bool {
	check, _ := ctx.Value(cacheAdmissionKey{}).(func(context.Context) error)
	return check != nil && ctx.Err() == nil && check(ctx) == nil && ctx.Err() == nil
}

// Shared routes must surface transport loss even if a connector can still
// return a partial result from an earlier HTTP request.
func WithSharedRoute(ctx context.Context) context.Context {
	return context.WithValue(ctx, sharedRouteKey{}, new(atomic.Bool))
}

func IsSharedRoute(ctx context.Context) bool {
	return ctx.Value(sharedRouteKey{}) != nil
}

// Keep transport evidence independent of the final mutation outcome.
func MarkSharedRouteLost(ctx context.Context) {
	if lost, ok := ctx.Value(sharedRouteKey{}).(*atomic.Bool); ok {
		lost.Store(true)
	}
}

func SharedRouteLost(ctx context.Context) bool {
	lost, ok := ctx.Value(sharedRouteKey{}).(*atomic.Bool)
	return ok && lost.Load()
}
