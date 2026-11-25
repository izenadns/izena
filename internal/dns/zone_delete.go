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
	details := map[string]string{"zone_id": zoneID}
	handle, lifecycle, err := s.startZoneLifecycle(ctx, actor, environmentID, serverID, audit.ActionZoneDelete, zoneID, zoneID, details)
	if err != nil {
		return err
	}
	metadata, err := lifecycle.Client.GetZoneMetadata(ctx, zoneID)
	if err != nil && !errors.Is(err, connector.ErrNotFound) {
		mapped := mapReaderError(err)
		s.finishAudit(ctx, handle, mapped, audit.Completion{})
		return mapped
	}
	if err == nil {
		details["zone_name"], details["zone_kind"] = metadata.Name, metadata.Kind
		if !metadata.DeleteZone {
			err := unavailableZoneMutation(metadata)
			s.finishAudit(ctx, handle, err, audit.Completion{Details: details})
			return err
		}
	}
	// A recreated zone must never inherit grants from any registration.
	if err := lifecycle.InvalidateGrantValidation(ctx); err != nil {
		s.finishAudit(ctx, handle, ErrZoneDependency, audit.Completion{Details: details})
		return ErrZoneDependency
	}
	resources := make([]authz.Resource, 0, len(lifecycle.Registrations))
	for _, registration := range lifecycle.Registrations {
		resources = append(resources, authz.Zone(registration.EnvironmentID, authz.ZoneTarget{ServerID: registration.ID, ZoneID: zoneID}))
	}
	if _, err := s.zoneGrants.DeleteResourceGrants(ctx, resources...); err != nil {
		s.finishAudit(ctx, handle, ErrZoneDependency, audit.Completion{Details: details})
		return ErrZoneDependency
	}
	if err := lifecycle.Client.DeleteZone(ctx, zoneID); err != nil && !errors.Is(err, connector.ErrNotFound) {
		mapped := mapMutationError(err)
		s.finishAudit(ctx, handle, mapped, audit.Completion{Details: details})
		return mapped
	}
	s.finishAudit(ctx, handle, nil, audit.Completion{Details: details})
	return nil
}
