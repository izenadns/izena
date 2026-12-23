package dns

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/izenadns/izena/internal/server"
)

var ErrNotDispatched = errors.New("DNS operation stopped before dispatch")

// Call after authorization and capability checks, immediately before the
// mutating connector operation. Deletion also protects its grant cleanup.
func (s *execution) guard(ctx context.Context) error {
	kind := db.InventoryDispatch
	switch s.intent.Action {
	case audit.ActionZoneRectify, audit.ActionZoneNotify:
		kind = db.MaintenanceDispatch
	case audit.ActionZoneDelete:
		kind = db.DeleteDispatch
	}
	if err := s.dispatches.BeginDNSDispatch(ctx, s.handle.ID, *s.intent.ServerID, kind, s.zoneKey); err != nil {
		return ErrNotDispatched
	}
	s.dispatched = true
	if ctx.Err() != nil {
		return ErrNotDispatched
	}
	return nil
}

type execution struct {
	expected, binding string
	*Service
	zoneKey    string
	handle     audit.Handle
	intent     audit.Input
	completion audit.Completion
	dispatched bool
}

func (s *Service) mutation(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, action audit.Action, resourceID, zoneID, rrsetName, rrsetType string, details map[string]string) *execution {
	requestID := observability.RequestIDFromContext(ctx)
	if requestID == "" {
		requestID = uuid.NewString()
	}
	return &execution{Service: s, intent: audit.Input{EnvironmentID: &environmentID, ServerID: &serverID, Actor: actor, Action: action,
		ResourceType: actionResourceType(action), ResourceID: resourceID, ZoneID: zoneID,
		RRsetName: rrsetName, RRsetType: rrsetType, RequestID: requestID, Details: details}}
}

func runMutation[T any](ctx context.Context, op *execution, run func(context.Context) (T, error)) (T, error) {
	var value T
	err := op.execute(ctx, func(ctx context.Context) error {
		var err error
		value, err = run(ctx)
		return err
	})
	return value, err
}

func (s *execution) execute(ctx context.Context, run func(context.Context) error) error {
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	i := s.intent
	role := authz.RelationOperator
	switch i.Action {
	case audit.ActionZoneCreate, audit.ActionZoneDelete:
		role = authz.RelationOwner
	case audit.ActionDNSSECUpdate, audit.ActionZoneUpdate:
		role = authz.RelationAdmin
	}
	err := s.servers.WithZoneWrite(ctx, i.Actor, *i.EnvironmentID, *i.ServerID, i.ZoneID, role, func(ctx context.Context, target server.WriteTarget) error {
		handle, err := s.audit.Start(ctx, i)
		if err != nil {
			slog.ErrorContext(ctx, "DNS audit start failed", "request_id", i.RequestID, "action", i.Action)
			return ErrNotDispatched
		}
		s.handle = handle
		s.binding = target.Binding

		switch i.Action {
		case audit.ActionRRsetReplace, audit.ActionRRsetDelete, audit.ActionRecordCreate, audit.ActionRecordUpdate, audit.ActionRecordDelete:
			s.zoneKey = target.ZoneKey
		}
		err = run(ctx)

		if errors.Is(err, ErrVersionMismatch) || errors.Is(err, ErrMemberConflict) {
			s.servers.InvalidateZoneReads(ctx, *i.ServerID, target.ZoneKey)
		} else if errors.Is(err, ErrZoneAuthentication) {
			s.servers.InvalidateZoneReads(ctx, *i.ServerID, "")
		}

		cleanup, stop := requestcontext.Cleanup(ctx, 2*time.Second)
		defer stop()
		if failure := s.finalizer(err)(cleanup); failure != nil {
			s.audit.NoteFinalizationFailure()
			slog.ErrorContext(ctx, "DNS outcome persistence failed", "event_id", handle.ID, "request_id", i.RequestID)
		}
		return err
	})
	if s.handle.ID == uuid.Nil {
		if errors.Is(err, db.ErrDispatchBusy) || errors.Is(err, db.ErrServerChanged) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return ErrNotDispatched
		}
		return mapServerError(err)
	}
	return err
}
