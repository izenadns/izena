package dns

import (
	"context"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

var zoneSettingKey = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func (s *Service) GetZoneSettings(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.ZoneSettings, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return connector.ZoneSettings{}, ErrZoneInput
	}
	operationCtx, cancel := s.operationContext(ctx)
	defer cancel()
	settings, err := s.servers.GetZoneSettings(operationCtx, actor, environmentID, serverID, zoneID)
	return settings, mapZoneReadError(err)
}

func (s *Service) PatchZoneSettings(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, patch connector.ZoneSettingsPatch) (connector.ZoneSettings, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) || !validZoneSettingsPatch(patch) {
		return connector.ZoneSettings{}, ErrZoneInput
	}
	keys := append(slices.Collect(maps.Keys(patch.Set)), patch.Reset...)
	slices.Sort(keys)
	return runMutation(ctx, s, func(ctx context.Context) (connector.ZoneSettings, error) {
		handle, err := s.startAudit(ctx, actor, environmentID, serverID, audit.ActionZoneUpdate, zoneID, zoneID, "", "", map[string]string{"zone_id": zoneID, "setting_keys": strings.Join(keys, ",")})
		if err != nil {
			return connector.ZoneSettings{}, err
		}
		client, err := s.zoneAdministrationClient(ctx, actor, environmentID, serverID, zoneID)
		if err != nil {
			s.finishAudit(ctx, handle, err, audit.Completion{})
			return connector.ZoneSettings{}, err
		}
		settings, ok := client.(connector.ZoneSettingsOperations)
		if !ok {
			s.finishAudit(ctx, handle, ErrZoneUnsupported, audit.Completion{})
			return connector.ZoneSettings{}, ErrZoneUnsupported
		}
		if err := settings.PatchZoneSettings(ctx, zoneID, patch); err != nil {
			err = mapMutationError(err)
			s.finishAudit(ctx, handle, err, audit.Completion{})
			return connector.ZoneSettings{}, err
		}
		current, err := settings.GetZoneSettings(ctx, zoneID)
		if err != nil {
			err = errors.Join(ErrZoneMutationUncertain, mapReaderError(err))
			s.finishAudit(ctx, handle, err, audit.Completion{})
			return connector.ZoneSettings{}, err
		}
		s.finishAudit(ctx, handle, nil, audit.Completion{})
		return current, nil
	})
}

func validZoneSettingsPatch(patch connector.ZoneSettingsPatch) bool {
	count := len(patch.Set) + len(patch.Reset)
	if count == 0 || count > 32 {
		return false
	}
	seen := make(map[string]bool, count)
	for _, key := range append(slices.Collect(maps.Keys(patch.Set)), patch.Reset...) {
		if seen[key] || !zoneSettingKey.MatchString(key) {
			return false
		}
		seen[key] = true
	}
	return true
}
