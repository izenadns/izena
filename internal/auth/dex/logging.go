package dex

import (
	"context"
	"log/slog"
)

// Provider failures can contain upstream response bodies and credential-entry
// data. Do not forward vendor messages, attributes or attached logger fields.
// Application errors retain their project-owned diagnostic codes separately.
type identityLogBoundary struct{ target slog.Handler }

func identityLogger(target *slog.Logger) *slog.Logger {
	return slog.New(identityLogBoundary{target: target.Handler()})
}

func (h identityLogBoundary) Enabled(ctx context.Context, level slog.Level) bool {
	return h.target.Enabled(ctx, level)
}
func (h identityLogBoundary) Handle(ctx context.Context, record slog.Record) error {
	safe := slog.NewRecord(record.Time, record.Level, "embedded identity event", record.PC)
	safe.AddAttrs(slog.String("component", "dex"))
	// Map exact upstream literals to project-owned event codes. Never copy a
	// dynamic message, reason, error, identity or inherited logger attribute.
	code := "identity_event"
	switch record.Message {
	case "rotating signing keys":
		code = "signing_key_rotation_started"
	case "keys rotated":
		code = "signing_key_rotation_completed"
	case "failed to rotate keys":
		code = "signing_key_rotation_failed"
	case "failed to parse provider metadata":
		code = "provider_metadata_invalid"
	}
	safe.AddAttrs(slog.String("event", code))
	return h.target.Handle(ctx, safe)
}
func (h identityLogBoundary) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h identityLogBoundary) WithGroup(string) slog.Handler      { return h }
