package dns

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

var ErrZoneGrantsRemoved = errors.New("selected zone grants were removed")

func (s *Service) DeleteZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) error {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return ErrZoneInput
	}
	op := s.mutation(ctx, actor, environmentID, serverID, audit.ActionZoneDelete, zoneID, zoneID, "", "", map[string]string{"zone_id": zoneID})
	return op.execute(ctx, op.deleteZone)
}

func (s *execution) deleteZone(ctx context.Context) error {
	zoneID := s.intent.ZoneID
	details := map[string]string{"zone_id": zoneID}
	lifecycle, err := s.startZoneLifecycle(ctx)
	if err != nil {
		return err
	}
	s.completion.Details = details
	metadata, err := lifecycle.Client.GetZoneMetadata(ctx, zoneID)
	if err != nil && !errors.Is(err, connector.ErrNotFound) {
		return mapReaderError(err)
	}
	if err == nil {
		details["zone_name"], details["zone_kind"] = metadata.Name, metadata.Kind
		if !metadata.DeleteZone {
			return unavailableZoneMutation(metadata)
		}
	}
	if check, ok := lifecycle.Client.(interface{ CheckProvider(context.Context) error }); ok {
		if err := check.CheckProvider(ctx); err != nil {
			return err
		}
	}
	if err := s.guard(ctx); err != nil {
		return err
	}
	// A recreated zone must never inherit grants from any registration.
	if err := lifecycle.InvalidateGrantValidation(ctx); err != nil {
		return ErrZoneDependency
	}
	resources := make([]authz.Resource, 0, len(lifecycle.Registrations))
	for _, registration := range lifecycle.Registrations {
		resources = append(resources, authz.Zone(registration.EnvironmentID, authz.ZoneTarget{ServerID: registration.ID, ZoneID: zoneID}))
	}
	removed, err := s.zoneGrants.DeleteResourceGrants(ctx, resources...)
	if err != nil {
		return ErrZoneDependency
	}
	if err = s.dispatches.SendDNSDeletion(ctx, s.handle.ID); err != nil {
		err = ErrNotDispatched
	} else {
		err = lifecycle.Client.DeleteZone(ctx, zoneID)
		if err == nil || errors.Is(err, connector.ErrNotFound) {
			return nil
		}
		err = mapMutationError(err)
	}
	if removed {
		return errors.Join(err, ErrZoneGrantsRemoved)
	}
	return err
}
