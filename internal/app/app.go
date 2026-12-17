// Package app owns process composition and lifecycle ordering.
package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/izenadns/izena/internal/config"
)

// Component is a startup dependency that owns a bounded process resource.
// Implementations must make Close safe after a partial Start failure.
type Component interface {
	Start(context.Context) error
	Close(context.Context) error
}

// Telemetry is initialized before application composition and flushes only
// after requests and other dependencies have stopped producing signals.
type Telemetry interface {
	Shutdown(context.Context) error
}

// HTTPServer is the small lifecycle surface used by the composition root.
type HTTPServer interface {
	ListenAndServe() error
	Shutdown(context.Context) error
	Close() error
}

// Readiness is the minimal lifecycle hook used to publish process readiness
// only after every required startup component succeeds.
type Readiness interface {
	SetReady()
	SetNotReady()
}

type Dependencies struct {
	Telemetry      Telemetry
	Infrastructure []Component
	// BuildServices runs once, after all infrastructure components start.
	BuildServices func() (Services, error)
	// ReportFailure records the error of a failed run while telemetry can
	// still export it.
	ReportFailure func(error)
}

// Services are constructed after infrastructure starts. Components start in
// the order supplied by the composition root.
type Services struct {
	Components []Component
	Readiness  Readiness
	HTTP       HTTPServer
	// Stop consumers after HTTP drains and before closing their dependencies.
	DrainWorkers func(context.Context) error
}

// Run starts dependencies in order, serves HTTP, and closes resources in
// reverse order after cancellation or a fatal server error.
func Run(ctx context.Context, cfg config.Config, deps Dependencies) error {
	// A stop signal cancels startup, but must not tear down dependencies while
	// HTTP requests are still draining. Preserve context values in both phases.
	runContext, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stopStartupCancellation := context.AfterFunc(ctx, cancel)
	defer stopStartupCancellation()

	var started []Component
	failStartup := func(err error) error {
		cancel()
		return closeStarted(started, deps, cfg.HTTP.ShutdownTimeout, err)
	}
	start := func(components []Component) error {
		for _, component := range components {
			if err := ctx.Err(); err != nil {
				return err
			}
			started = append(started, component)
			if err := component.Start(runContext); err != nil {
				return err
			}
		}
		return nil
	}
	if err := start(deps.Infrastructure); err != nil {
		return failStartup(err)
	}
	if err := ctx.Err(); err != nil {
		return failStartup(err)
	}
	services, err := deps.BuildServices()
	if err != nil {
		return failStartup(err)
	}
	if services.Readiness != nil {
		services.Readiness.SetNotReady()
	}
	if err := start(services.Components); err != nil {
		return failStartup(err)
	}

	stopStartupCancellation()
	if err := ctx.Err(); err != nil {
		return failStartup(err)
	}
	if services.HTTP == nil {
		cancel()
		return closeStarted(started, deps, cfg.HTTP.ShutdownTimeout, nil)
	}
	if services.Readiness != nil {
		services.Readiness.SetReady()
	}

	serveDone := make(chan struct{})
	var serveErr error
	go func() {
		serveErr = services.HTTP.ListenAndServe()
		close(serveDone)
	}()

	select {
	case <-serveDone:
	case <-ctx.Done():
	}
	if services.Readiness != nil {
		services.Readiness.SetNotReady()
	}
	shutdownContext, cancelShutdown := context.WithTimeout(context.Background(), cfg.HTTP.ShutdownTimeout)
	defer cancelShutdown()
	drainErr := drainHTTP(services.HTTP, serveDone, shutdownContext)
	var workerErr error
	if services.DrainWorkers != nil && shutdownContext.Err() == nil {
		workerErr = services.DrainWorkers(shutdownContext)
	}
	cancel()
	closeErr := closeComponents(started, shutdownContext)
	var serverErr error
	select {
	case <-serveDone:
		serverErr = normalizeServerError(serveErr)
	default:
	}
	err = errors.Join(serverErr, normalizeShutdownError(drainErr), normalizeShutdownError(workerErr), closeErr)
	if shutdownContext.Err() != nil {
		// Exhausting the shutdown budget is expected after a signal, but must
		// not hide the listener failure that initiated shutdown.
		slog.Default().Warn("shutdown grace period exceeded; forced cleanup may still be running")
		err = serverErr
	}
	return finish(deps, shutdownContext, err)
}

func drainHTTP(server HTTPServer, serveDone <-chan struct{}, shutdownContext context.Context) error {
	shutdownErr := server.Shutdown(shutdownContext)
	if shutdownErr != nil || shutdownContext.Err() != nil {
		// Shutdown does not close active connections when its deadline expires.
		shutdownErr = errors.Join(shutdownErr, server.Close())
	}
	select {
	case <-serveDone:
	case <-shutdownContext.Done():
		shutdownErr = errors.Join(shutdownErr, shutdownContext.Err(), server.Close())
	}
	return shutdownErr
}

func closeStarted(components []Component, deps Dependencies, timeout time.Duration, cause error) error {
	closeContext, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return finish(deps, closeContext, errors.Join(cause, closeComponents(components, closeContext)))
}

func closeComponents(components []Component, closeContext context.Context) error {
	errs := make([]error, 0, len(components))
	for index := len(components) - 1; index >= 0; index-- {
		if err := components[index].Close(closeContext); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// finish reports a failed run and then flushes telemetry, which stops last so
// that the report is exported.
func finish(deps Dependencies, closeContext context.Context, err error) error {
	if err != nil && deps.ReportFailure != nil {
		deps.ReportFailure(err)
	}
	if deps.Telemetry != nil {
		if shutdownErr := deps.Telemetry.Shutdown(closeContext); shutdownErr != nil {
			slog.Default().Error("telemetry shutdown failed", "code", "telemetry_shutdown_failed")
		}
	}
	return err
}

func normalizeShutdownError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	return err
}

func normalizeServerError(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
