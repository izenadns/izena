package dns

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

// ActionResult describes completion of a synchronous DNS provider action. A
// completed result means the server accepted and returned from the documented
// endpoint; it does not claim future DNS convergence.
type ActionResult struct {
	Status string
}

func (s *Service) RunZoneAction(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, expected string, endpoint *uuid.UUID, required connector.ZoneAction) (ActionResult, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return ActionResult{}, ErrZoneInput
	}
	var auditAction audit.Action
	var action func(connector.ZoneMutator, context.Context, string) error
	effect, status := db.MaintenanceDispatch, "completed"
	switch required {
	case connector.ActionRectify:
		auditAction, action = audit.ActionZoneRectify, connector.ZoneMutator.RectifyZone
	case connector.ActionNotify:
		auditAction, action = audit.ActionZoneNotify, connector.ZoneMutator.NotifyZone
	case connector.ActionAXFR:
		auditAction, action = audit.ActionZoneAXFR, connector.ZoneMutator.AxfrZone
		effect, status = db.CountDispatch, "accepted"
	default:
		return ActionResult{}, ErrZoneInput
	}
	op := s.mutation(actor, environmentID, serverID, zoneID, expected, effect)
	event := audit.Input{Action: auditAction, ResourceType: "zone", ResourceID: zoneID, Details: map[string]string{"zone_id": zoneID}}
	op.endpointAction, op.endpoint = true, endpoint
	return runMutation(ctx, op, event, func(ctx context.Context) (ActionResult, error) {
		return op.zoneAction(ctx, required, action, status)
	})
}

func (s *execution) zoneAction(ctx context.Context, required connector.ZoneAction, action func(connector.ZoneMutator, context.Context, string) error, successStatus string) (ActionResult, error) {
	zoneID := s.zoneID
	mutator := s.client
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
