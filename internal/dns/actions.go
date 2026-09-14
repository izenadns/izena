package dns

import (
	"context"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/pdns"
)

// ActionResult describes completion of a synchronous PowerDNS action. A
// completed result means the server accepted and returned from the documented
// endpoint; it does not claim future DNS convergence.
type ActionResult struct {
	Status string
}

func (s *Service) RectifyZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (ActionResult, error) {
	return s.runZoneAction(ctx, actor, environmentID, serverID, zoneID, audit.ActionZoneRectify, "completed", func(actionCtx context.Context, mutator pdns.ZoneMutator) error {
		return mutator.RectifyZone(actionCtx, zoneID)
	}, func(kind string) bool {
		return kind != "secondary"
	})
}

func (s *Service) NotifyZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (ActionResult, error) {
	return s.runZoneAction(ctx, actor, environmentID, serverID, zoneID, audit.ActionZoneNotify, "completed", func(actionCtx context.Context, mutator pdns.ZoneMutator) error {
		return mutator.NotifyZone(actionCtx, zoneID)
	}, func(kind string) bool {
		return kind == "primary"
	})
}

func (s *Service) AxfrZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (ActionResult, error) {
	return s.runZoneAction(ctx, actor, environmentID, serverID, zoneID, audit.ActionZoneAXFR, "accepted", func(actionCtx context.Context, mutator pdns.ZoneMutator) error {
		return mutator.AxfrZone(actionCtx, zoneID)
	}, func(kind string) bool {
		return kind == "secondary"
	})
}

func (s *Service) runZoneAction(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, auditAction audit.Action, successStatus string, action func(context.Context, pdns.ZoneMutator) error, applicable func(string) bool) (ActionResult, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !validZoneID(zoneID) {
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
		if !applicable(metadata.Kind) {
			s.finishAudit(ctx, auditHandle, ErrZoneUnsupported, audit.Completion{Details: details})
			return ActionResult{}, ErrZoneUnsupported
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
