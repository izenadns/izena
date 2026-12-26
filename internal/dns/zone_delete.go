package dns

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

var ErrZoneGrantsRemoved = errors.New("selected zone grants were removed")

func (s *Service) DeleteZone(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, expected string) error {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return ErrZoneInput
	}
	op := s.mutation(actor, environmentID, serverID, zoneID, expected, db.DeleteDispatch)
	event := audit.Input{Action: audit.ActionZoneDelete, ResourceType: "zone", ResourceID: zoneID, Details: map[string]string{"zone_id": zoneID}}
	return op.execute(ctx, event, op.deleteZone)
}

func (s *execution) deleteZone(ctx context.Context) error {
	zoneID := s.zoneID
	details := map[string]string{"zone_id": zoneID}
	s.completion.Details = details
	metadata, err := s.client.GetZoneMetadata(ctx, zoneID)
	if err != nil && !errors.Is(err, connector.ErrNotFound) {
		return mapReaderError(err)
	}
	if err == nil {
		s.cacheApex = metadata.CacheApex
		details["zone_name"], details["zone_kind"] = metadata.Name, metadata.Kind
		if !metadata.DeleteZone {
			return unavailableZoneMutation(metadata)
		}
	}
	if check, ok := s.client.(interface{ CheckProvider(context.Context) error }); ok {
		if err := check.CheckProvider(ctx); err != nil {
			return err
		}
	}
	if err := s.guard(ctx); err != nil {
		return err
	}
	// A recreated zone must never inherit grants from any registration.
	if err := s.target.InvalidateGrantValidation(ctx); err != nil {
		return ErrZoneDependency
	}
	resources := make([]authz.Resource, 0, len(s.target.Registrations))
	for _, registration := range s.target.Registrations {
		resources = append(resources, authz.Zone(registration.EnvironmentID, authz.ZoneTarget{ServerID: registration.ID, ZoneID: zoneID}))
	}
	removed, err := s.zoneGrants.DeleteResourceGrants(ctx, resources...)
	if err != nil {
		return ErrZoneDependency
	}
	if err = s.dispatches.SendDNSDeletion(ctx, s.dispatch); err != nil || ctx.Err() != nil {
		err = ErrNotDispatched
	} else {
		err = s.client.DeleteZone(ctx, zoneID)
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
