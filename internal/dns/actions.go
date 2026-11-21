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
	return s.runZoneAction(ctx, actor, environmentID, serverID, zoneID, audit.ActionZoneRectify, "completed", func(actionCtx context.Context, mutator connector.ZoneMutator) error {
		return mutator.RectifyZone(actionCtx, zoneID)
	}, connector.ActionRectify)
}

func (s *Service) NotifyZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (ActionResult, error) {
	return s.runZoneAction(ctx, actor, environmentID, serverID, zoneID, audit.ActionZoneNotify, "completed", func(actionCtx context.Context, mutator connector.ZoneMutator) error {
		return mutator.NotifyZone(actionCtx, zoneID)
	}, connector.ActionNotify)
}

func (s *Service) AxfrZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (ActionResult, error) {
	return s.runZoneAction(ctx, actor, environmentID, serverID, zoneID, audit.ActionZoneAXFR, "accepted", func(actionCtx context.Context, mutator connector.ZoneMutator) error {
		return mutator.AxfrZone(actionCtx, zoneID)
	}, connector.ActionAXFR)
}

func (s *Service) runZoneAction(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, auditAction audit.Action, successStatus string, action func(context.Context, connector.ZoneMutator) error, required connector.ZoneAction) (ActionResult, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return ActionResult{}, ErrZoneInput
	}
	return runMutation(ctx, s, func(ctx context.Context) (ActionResult, error) {
		auditHandle, err := s.startAudit(ctx, actor, environmentID, serverID, auditAction, zoneID, zoneID, "", "", map[string]string{"zone_id": zoneID})
		if err != nil {
			return ActionResult{}, err
		}
		mutator, err := s.zoneMutationClient(ctx, actor, environmentID, serverID, zoneID)
		if err != nil {
			s.finishAudit(ctx, auditHandle, err, audit.Completion{})
			return ActionResult{}, err
		}
		metadata, err := mutator.GetZoneMetadata(ctx, zoneID)
		if err != nil {
			mapped := mapReaderError(err)
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{})
			return ActionResult{}, mapped
		}
		details := map[string]string{"zone_name": metadata.Name, "zone_kind": metadata.Kind}
		if !slices.Contains(metadata.Actions, required) {
			err := unavailableZoneMutation(metadata)
			s.finishAudit(ctx, auditHandle, err, audit.Completion{Details: details})
			return ActionResult{}, err
		}
		if err := action(ctx, mutator); err != nil {
			mapped := mapMutationError(err)
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{Details: details})
			return ActionResult{}, mapped
		}
		details["status"] = successStatus
		s.finishAudit(ctx, auditHandle, nil, audit.Completion{Details: details})
		return ActionResult{Status: successStatus}, nil
	})
}
