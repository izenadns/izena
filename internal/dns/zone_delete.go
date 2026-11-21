package dns

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

func (s *Service) DeleteZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) error {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return ErrZoneInput
	}
	return s.lockMutation(ctx, func(ctx context.Context) error {
		return s.deleteZoneLocked(ctx, actor, environmentID, serverID, zoneID)
	})
}

func (s *Service) deleteZoneLocked(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) error {
	if err := s.authorizeEnvironmentOwner(ctx, actor, environmentID); err != nil {
		return err
	}
	details := map[string]string{"zone_id": zoneID}
	handle, err := s.startAudit(ctx, actor, environmentID, serverID, audit.ActionZoneDelete, zoneID, zoneID, "", "", details)
	if err != nil {
		return err
	}
	// Resolve and authorize the transport before changing any grants.
	mutator, err := s.mutationClient(ctx, actor, environmentID, serverID)
	if err != nil {
		s.finishAudit(ctx, handle, err, audit.Completion{})
		return err
	}
	registrations, err := s.servers.ZoneRegistrations(ctx, environmentID, serverID)
	if err != nil {
		mapped := mapServerError(err)
		s.finishAudit(ctx, handle, mapped, audit.Completion{})
		return mapped
	}
	metadata, err := mutator.GetZoneMetadata(ctx, zoneID)
	if err != nil && !errors.Is(err, connector.ErrNotFound) {
		mapped := mapReaderError(err)
		s.finishAudit(ctx, handle, mapped, audit.Completion{})
		return mapped
	}
	if err == nil {
		details["zone_name"], details["zone_kind"] = metadata.Name, metadata.Kind
	}
	// A recreated zone must never inherit the deleted zone's access grants.
	if err := s.zoneGrants.DeleteZoneGrants(ctx, zoneID, registrations...); err != nil {
		s.finishAudit(ctx, handle, ErrZoneDependency, audit.Completion{Details: details})
		return ErrZoneDependency
	}
	if err := mutator.DeleteZone(ctx, zoneID); err != nil && !errors.Is(err, connector.ErrNotFound) {
		mapped := mapMutationError(err)
		s.finishAudit(ctx, handle, mapped, audit.Completion{Details: details})
		return mapped
	}
	s.finishAudit(ctx, handle, nil, audit.Completion{Details: details})
	return nil
}
