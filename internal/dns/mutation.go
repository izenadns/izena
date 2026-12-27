package dns

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/izenadns/izena/internal/server"
)

var ErrNotDispatched = errors.New("DNS operation stopped before dispatch")

// One request owns its audit and dispatch. A different endpoint may be
// selected only while preflight is still read-only.
type execution struct {
	*Service
	actor                    authz.Principal
	environmentID            uuid.UUID
	zoneID, expected         string
	handle                   audit.Handle
	completion               audit.Completion
	dispatch                 db.DNSDispatch
	target                   server.WriteTarget
	client                   connector.ZoneMutator
	cacheApex, createdKey    string
	endpointAction, reserved bool
	endpoint                 *uuid.UUID
}

func (s *Service) mutation(actor authz.Principal, env, id uuid.UUID, zoneID, expected string, effect db.DispatchEffect) *execution {
	return &execution{
		Service: s, actor: actor, environmentID: env, zoneID: zoneID, expected: expected,
		dispatch: db.DNSDispatch{Effect: effect, ServerID: id},
	}
}

func runMutation[T any](ctx context.Context, op *execution, event audit.Input, run func(context.Context) (T, error)) (T, error) {
	var value T
	err := op.execute(ctx, event, func(ctx context.Context) error {
		var err error
		value, err = run(ctx)
		return err
	})
	return value, err
}

func (s *execution) execute(ctx context.Context, event audit.Input, run func(context.Context) error) error {
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	event.Actor, event.EnvironmentID, event.Parent = s.actor, &s.environmentID, new(db.ServerParent(s.dispatch.ServerID))
	event.ItemID = s.zoneID
	event.RequestID = observability.RequestIDFromContext(ctx)
	if event.RequestID == "" {
		event.RequestID = uuid.NewString()
	}
	audit.SetRequestTarget(ctx, event)
	role := authz.RelationOperator
	switch s.dispatch.Effect {
	case db.CreateDispatch, db.DeleteDispatch:
		role = authz.RelationOwner
	case db.SigningDispatch, db.MembershipDispatch:
		role = authz.RelationAdmin
	}
	var completed time.Time
	err := s.servers.WithZoneWrite(ctx, s.actor, s.environmentID, s.dispatch.ServerID, s.zoneID, role, func(ctx context.Context, target server.WriteTarget) error {
		audit.MarkRequestRecorded(ctx)
		handle, err := s.audit.Start(ctx, event)
		if err != nil {
			slog.ErrorContext(ctx, "DNS audit start failed", "request_id", event.RequestID, "action", event.Action)
			return ErrNotDispatched
		}
		s.handle, s.target = handle, target
		s.dispatch.ID, s.dispatch.ZoneKey = handle.ID, target.ZoneKey
		err = s.perform(ctx, run)
		if errors.Is(err, ErrVersionMismatch) || errors.Is(err, ErrMemberConflict) {
			s.servers.InvalidateZoneReads(ctx, target.Record.ID, target.ZoneKey)
		} else if errors.Is(err, ErrZoneAuthentication) {
			s.servers.InvalidateZoneReads(ctx, target.Record.ID, "")
		}
		cleanup, stop := requestcontext.Cleanup(ctx, 2*time.Second)
		defer stop()
		finalize := s.finalizer(err)
		var persistErr error
		if s.reserved {
			completed, persistErr = s.dispatches.FinishDNSDispatch(cleanup, s.dispatch, errors.Is(err, ErrZoneMutationUncertain), s.createdKey, finalize)
		} else {
			persistErr = finalize(cleanup)
		}
		if persistErr != nil {
			s.audit.NoteFinalizationFailure()
			slog.ErrorContext(ctx, "DNS outcome persistence failed", "event_id", handle.ID, "request_id", event.RequestID)
		}
		return err
	})
	if s.handle.ID == uuid.Nil {
		if errors.Is(err, db.ErrDispatchBusy) || errors.Is(err, db.ErrServerChanged) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return ErrNotDispatched
		}
		return mapServerError(err)
	}
	row := s.target.Record
	if s.flush != nil && !completed.IsZero() && len(row.Members) > 1 && s.cacheApex != "" && (err == nil || errors.Is(err, ErrZoneMutationUncertain)) {
		cleanup, stop := requestcontext.Cleanup(ctx, time.Second)
		defer stop()
		s.flush(cleanup, row.ProviderID, row.ID, row.ConfigurationUpdatedAt.UnixMicro(), s.cacheApex, completed)
	}
	return err
}

func (s *execution) perform(ctx context.Context, run func(context.Context) error) error {
	row := s.target.Record
	var pin uuid.UUID
	if s.endpoint != nil {
		pin = *s.endpoint
		if pin == uuid.Nil || !slices.ContainsFunc(row.MembersOrSelf(), func(m db.ServerEndpoint) bool { return m.ID == pin }) {
			return ErrZoneInput
		}
	} else if s.endpointAction && len(row.Members) != 0 {
		return ErrZoneInput
	}
	if err := s.dispatches.CheckDNSDispatch(ctx, row.ID, s.dispatch.ZoneKey); err != nil {
		return ErrNotDispatched
	}
	recordEdit := s.dispatch.Effect == db.CountDispatch && !s.endpointAction
	if !recordEdit && s.dispatch.Effect != db.CreateDispatch {
		if s.expected == "" {
			return ErrVersionRequired
		}
		if s.expected != s.target.Binding {
			return ErrVersionMismatch
		}
	}
	err := ErrNotDispatched
	for _, route := range server.Routes(row, s.rotation.Add(1)-1, pin) {
		attempt := ctx
		if len(row.Members) > 0 {
			attempt = requestcontext.WithSharedRoute(ctx)
			s.dispatch.EndpointID, s.dispatch.RouteRevision = route.ID, route.RouteRevision
		}
		s.completion, s.cacheApex = audit.Completion{}, ""
		s.client, err = s.target.Client(route)
		if err != nil {
			return mapServerError(err)
		}
		if s.client == nil {
			return ErrZoneDependency
		}
		err = run(attempt)
		if ctx.Err() != nil || len(row.Members) == 0 || !requestcontext.SharedRouteLost(attempt) && !server.TransportFailure(err) {
			break
		}
		if lost := s.servers.MarkTransportLoss(ctx, row, route.ID); lost != nil || s.reserved || err == nil {
			break
		}
	}
	return err
}

// Only a confirmed reservation permits a send or removal of grants.
func (s *execution) guard(ctx context.Context) error {
	if requestcontext.SharedRouteLost(ctx) {
		return ErrNotDispatched
	}
	if err := s.dispatches.BeginDNSDispatch(ctx, &s.dispatch); err != nil {
		return ErrNotDispatched
	}
	s.reserved = true
	if ctx.Err() != nil {
		return ErrNotDispatched
	}
	return nil
}
