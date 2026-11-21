package server

import (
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

	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return ZonePage{}, ErrServerInput
	}
	scope, err := s.readScope(ctx, actor, environmentID)
	if err != nil {
		return ZonePage{}, err
	}
	serverKey := serverID.String()
	if !scope.serverVisible(serverKey) {
		return ZonePage{}, authz.ErrNotFound
	}
	client, err := s.clientForRecord(ctx, environmentID, serverID)
	if err != nil {
		return ZonePage{}, err
	}
	if scope.serverRole(serverKey) == "" {
		return scope.listGrantedZones(ctx, client, serverKey, input)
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
		target := authz.ZoneTarget{ServerID: serverKey, ZoneID: metadata.ID}
		if !target.Valid() {
			return ZonePage{}, connector.ErrMalformed
		}
		role := scope.zoneRole(serverKey, metadata.ID)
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

func (scope readScope) listGrantedZones(ctx context.Context, client connector.ZoneReader, serverID string, input connector.PageInput) (ZonePage, error) {
	after := ""
	if input.Cursor != "" {
		var ok bool
		after, ok = strings.CutPrefix(input.Cursor, grantedZoneCursor)
		if !ok || !authz.ValidZoneID(after) {
			return ZonePage{}, ErrServerInput
		}
	}

	roles := make(map[string]authz.Relation)
	for id, role := range scope.servers[serverID].zones {
		if id > after && role != "" {
			roles[id] = role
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
