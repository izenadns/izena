package server

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
)

const (
	defaultZonePageSize = 25
	maxZonePageSize     = 50
	maxZoneCursorLength = 4096
	serverZoneCursor    = "server:"
	grantedZoneCursor   = "grant:"
)

type ZonePage = connector.Page[Zone]

// ListZones reads one current page within the server or explicit-zone scope.
func (s *Service) ListZones(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, input connector.PageInput) (ZonePage, error) {
	if input.Limit == 0 {
		input.Limit = defaultZonePageSize
	}
	if input.Limit < 1 || input.Limit > maxZonePageSize || len(input.Cursor) > maxZoneCursorLength {
		return ZonePage{}, ErrServerInput
	}

	return browse[ZonePage](ctx, s, read{Kind: "zones", Actor: actor, EnvironmentID: environmentID, ServerID: serverID, Page: input})
}

func (scope readScope) listZones(ctx context.Context, client connector.ZoneReader, serverID uuid.UUID, input connector.PageInput) (ZonePage, error) {
	inheritedRole := scope.serverRole(serverID)
	if inheritedRole == "" {
		return scope.listGrantedZones(ctx, client, serverID, input)
	}

	if input.Cursor != "" {
		cursor, ok := strings.CutPrefix(input.Cursor, serverZoneCursor)
		if !ok || cursor == "" {
			return ZonePage{}, ErrServerInput
		}
		input.Cursor = cursor
	}
	page, err := client.ListZonesPage(ctx, input)
	if err != nil {
		if input.Cursor != "" && errors.Is(err, connector.ErrValidation) {
			return ZonePage{}, ErrServerInput
		}
		return ZonePage{}, err
	}

	result := ZonePage{Items: make([]Zone, 0, len(page.Items))}
	for _, metadata := range page.Items {
		target := authz.ZoneTarget{ServerID: serverID, ZoneID: metadata.ID}
		if !target.Valid() {
			return ZonePage{}, connector.ErrMalformed
		}
		role := cmp.Or(scope.roles[authz.Zone(scope.environmentID, target)], inheritedRole)
		result.Items = append(result.Items, inventoryZone(metadata, role))
	}
	if page.NextCursor != "" {
		result.NextCursor = serverZoneCursor + page.NextCursor
		if page.NextCursor == input.Cursor || len(result.NextCursor) > maxZoneCursorLength {
			return ZonePage{}, connector.ErrMalformed
		}
	}
	return result, nil
}

func (scope readScope) listGrantedZones(ctx context.Context, client connector.ZoneReader, serverID uuid.UUID, input connector.PageInput) (ZonePage, error) {
	after := ""
	if input.Cursor != "" {
		var ok bool
		after, ok = strings.CutPrefix(input.Cursor, grantedZoneCursor)
		if !ok || !authz.ValidZoneID(after) {
			return ZonePage{}, ErrServerInput
		}
	}

	roles := make(map[string]authz.Relation)
	for resource, role := range scope.roles {
		if resource.Kind == authz.ResourceZone && resource.ServerID == serverID && resource.ZoneID > after && role != "" {
			roles[resource.ZoneID] = role
		}
	}
	ids := slices.Sorted(maps.Keys(roles))
	count := min(len(ids), input.Limit)
	result := ZonePage{Items: make([]Zone, 0, count)}
	for _, id := range ids[:count] {
		metadata, err := client.GetZoneMetadata(ctx, id)
		if errors.Is(err, connector.ErrNotFound) || errors.Is(err, connector.ErrUnsupported) {
			continue
		}
		if err != nil {
			return ZonePage{}, err
		}
		if metadata.ID != id {
			return ZonePage{}, connector.ErrMalformed
		}
		result.Items = append(result.Items, inventoryZone(metadata, roles[id]))
	}
	if len(ids) > count {
		result.NextCursor = grantedZoneCursor + ids[count-1]
	}
	return result, nil
}

func inventoryZone(metadata connector.ZoneMetadata, role authz.Relation) Zone {
	return Zone{
		Zone: connector.Zone{
			ID: metadata.ID, Name: metadata.Name, Kind: metadata.Kind, Serial: metadata.Serial,
			DNSSEC: metadata.DNSSEC, DNSSECUnavailable: metadata.DNSSECUnavailable,
		},
		Role: role,
	}
}
