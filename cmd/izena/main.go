// Command izena runs the control plane.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/izenadns/izena/internal/app"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/izenadns/izena/internal/config"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/secrets"
)

func main() {
	os.Exit(run())
}

func run() int {
	showVersion := flag.Bool("version", false, "print build metadata and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.Current())
		return 0
	}

	cfg, err := config.Load()
	if err != nil {
		observability.LogStartupFailure(slog.Default(), observability.StartupConfig)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stderr, level := newStderrHandler(cfg.Logging)
	stderrLogger := observability.NewLogger(stderr, level, nil)
	slog.SetDefault(stderrLogger)
	info := buildinfo.Current()
	telemetry, err := observability.NewTelemetry(ctx, cfg.Telemetry, info, stderrLogger)
	if err != nil {
		observability.LogStartupFailure(stderrLogger, observability.StartupConfig)
		return 1
	}
	logger := observability.NewLogger(stderr, level, telemetry)
	slog.SetDefault(logger)
	if cfg.DevMode {
		logger.Warn("development mode is enabled for local use only")
	}
	logger.Info("starting izena", "version", info.Version, "commit", info.Commit, "build_date", info.BuildDate, "addr", cfg.HTTP.Addr)
	dependencies, err := newDependencies(cfg, ctx, telemetry, connectorhost.Bundled)
	if err != nil {
		observability.LogStartupFailure(logger, startupCode(err))
		shutdownContext, cancel := context.WithTimeout(context.Background(), cfg.HTTP.ShutdownTimeout)
		defer cancel()
		if shutdownErr := telemetry.Shutdown(shutdownContext); shutdownErr != nil {
			logger.Error("telemetry shutdown failed", "code", "telemetry_shutdown_failed")
		}
		return 1
	}
	dependencies.ReportFailure = func(err error) {
		observability.LogStartupFailure(logger, startupCode(err))
	}
	if err := app.Run(ctx, *cfg, dependencies); err != nil {
		return 1
	}
	return 0
}

func startupCode(err error) observability.StartupCode {
	switch {
	case errors.Is(err, config.ErrMissing), errors.Is(err, config.ErrInvalid), errors.Is(err, config.ErrUnreadable), errors.Is(err, config.ErrConflict):
		return observability.StartupConfig
	case errors.Is(err, db.ErrInvalidURL), errors.Is(err, db.ErrInvalidConfig), errors.Is(err, db.ErrStartup), errors.Is(err, db.ErrClosed), errors.Is(err, db.ErrQuery), errors.Is(err, db.ErrInvalidLock), errors.Is(err, db.ErrDirectoryInUse), errors.Is(err, db.ErrMigration), errors.Is(err, db.ErrFutureSchema):
		return observability.StartupDatabase
	case errors.Is(err, identity.ErrPasswordUnavailable), errors.Is(err, dex.ErrProviderConfiguration), errors.Is(err, dex.ErrInvalidDatabaseURL), errors.Is(err, dex.ErrStorageStartup), errors.Is(err, dex.ErrStorageClosed), errors.Is(err, dex.ErrIssuerUnavailable), errors.Is(err, dex.ErrIssuerStartup):
		return observability.StartupDex
	case errors.Is(err, authz.ErrUnavailable), errors.Is(err, authz.ErrAuthorizationStore), errors.Is(err, authz.ErrBootstrap), errors.Is(err, authz.ErrInvalidDatabaseURL), errors.Is(err, authz.ErrMigration):
		return observability.StartupOpenFGA
	case errors.Is(err, identity.ErrBootstrapRequired), errors.Is(err, identity.ErrBootstrapConflict), errors.Is(err, secrets.ErrInvalidKey):
		return observability.StartupConflict
	case errors.Is(err, identity.ErrBootstrapCompletion):
		return observability.StartupCompletion
	case errors.Is(err, identity.ErrBootstrapFailed):
		return observability.StartupBootstrap
	default:
		return observability.StartupFailure
	}
}

func newStderrHandler(cfg config.LoggingConfig) (slog.Handler, slog.Level) {
	level := slog.LevelInfo
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	options := &slog.HandlerOptions{AddSource: cfg.Source, Level: level}
	var handler slog.Handler
	if cfg.Format == "text" {
		handler = slog.NewTextHandler(os.Stderr, options)
	} else {
		handler = slog.NewJSONHandler(os.Stderr, options)
	}
	return handler, level
}
