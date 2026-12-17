package dns

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

// ActionResult describes completion of a synchronous DNS provider action. A
// completed result means the server accepted and returned from the documented
// endpoint; it does not claim future DNS convergence.
type ActionResult struct {
	Status string
}

func (s *Service) RectifyZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (ActionResult, error) {
	return s.runZoneAction(ctx, actor, environmentID, serverID, zoneID, audit.ActionZoneRectify)
}

func (s *Service) NotifyZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (ActionResult, error) {
	return s.runZoneAction(ctx, actor, environmentID, serverID, zoneID, audit.ActionZoneNotify)
}

func (s *Service) AxfrZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (ActionResult, error) {
	return s.runZoneAction(ctx, actor, environmentID, serverID, zoneID, audit.ActionZoneAXFR)
}

func (s *Service) runZoneAction(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, auditAction audit.Action) (ActionResult, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return ActionResult{}, ErrZoneInput
	}
	op := s.mutation(ctx, actor, environmentID, serverID, auditAction, zoneID, zoneID, "", "", map[string]string{"zone_id": zoneID})
	switch auditAction {
	case audit.ActionZoneRectify:
		return runMutation(ctx, op, func(ctx context.Context) (ActionResult, error) {
			return op.zoneAction(ctx, connector.ActionRectify, connector.ZoneMutator.RectifyZone, "completed")
		})
	case audit.ActionZoneNotify:
		return runMutation(ctx, op, func(ctx context.Context) (ActionResult, error) {
			return op.zoneAction(ctx, connector.ActionNotify, connector.ZoneMutator.NotifyZone, "completed")
		})
	default:
		return runMutation(ctx, op, func(ctx context.Context) (ActionResult, error) {
			return op.zoneAction(ctx, connector.ActionAXFR, connector.ZoneMutator.AxfrZone, "accepted")
		})
	}
}

func (s *execution) zoneAction(ctx context.Context, required connector.ZoneAction, action func(connector.ZoneMutator, context.Context, string) error, successStatus string) (ActionResult, error) {
	zoneID := s.intent.ZoneID
	mutator, err := s.zoneMutationClient(ctx)
	if err != nil {
		return ActionResult{}, err
	}
	metadata, err := mutator.GetZoneMetadata(ctx, zoneID)
	if err != nil {
		return ActionResult{}, mapReaderError(err)
	}
	details := map[string]string{"zone_name": metadata.Name, "zone_kind": metadata.Kind}
	s.completion.Details = details
	if !slices.Contains(metadata.Actions, required) {
		return ActionResult{}, unavailableZoneMutation(metadata)
	}
	if err := s.guard(ctx); err != nil {
		return ActionResult{}, err
	}
	if err := action(mutator, ctx, zoneID); err != nil {
		return ActionResult{}, mapMutationError(err)
	}
	details["status"] = successStatus
	return ActionResult{Status: successStatus}, nil
}
