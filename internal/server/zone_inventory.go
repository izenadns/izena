package server

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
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

	r := read{Actor: actor, Resource: authz.Parent(environmentID, db.ServerParent(serverID)), Page: &input}
	page, row, err := browse(ctx, s, &r, s.routedPage)
	if err != nil {
		return ZonePage{}, err
	}
	if !page.routeCurrent(row) {
		return ZonePage{}, ErrServerChanged
	}
	if len(page.Items) == 0 {
		return page.ZonePage, nil
	}

	// Only authorized evidence may invalidate other reads. Checking the
	// catalog can itself block, so verify the response again at delivery.
	if err := s.observations.ObservePage(ctx, row, page.Items); err != nil {
		return ZonePage{}, err
	}
	row, _, err = s.recheckRead(ctx, &r)
	if err != nil {
		return ZonePage{}, err
	}
	if !page.routeCurrent(row) {
		return ZonePage{}, ErrServerChanged
	}
	for i := range page.Items {
		page.Items[i].Transfer = nil
	}
	return page.ZonePage, nil
}

// ZoneIdentity is carried inside encrypted inventory reports. The object and
// apex digests identify matching facts. Neither authorizes
// access to a zone or identifies a registration by itself.
type ZoneIdentity struct {
	Object   string
	Kind     string
	Apex     string              `json:",omitempty"`
	RawName  string              `json:",omitempty"`
	Transfer *connector.Transfer `json:",omitempty"`
}

// ZoneKey identifies the same opaque zone across locks, deletion barriers,
// inventory marks and cached reads.
func ZoneKey(key secrets.MasterKey, id string) (string, error) {
	digest, err := key.KeyedDigest("zone-id-v1", []byte(id))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(digest), nil
}

func InventoryIdentity(key secrets.MasterKey, id, name, kind string, transfer *connector.Transfer) (ZoneIdentity, error) {
	object, err := ZoneKey(key, id)
	if err != nil {
		return ZoneIdentity{}, err
	}
	identity := ZoneIdentity{Object: object, Kind: inventoryLabel(kind), Transfer: transfer}
	if apex := inventoryApex(name); apex != "" {
		digest, err := key.KeyedDigest("inventory-apex-v1", []byte(apex))
		if err != nil {
			return ZoneIdentity{}, err
		}
		identity.Apex = base64.RawURLEncoding.EncodeToString(digest)
	} else {
		// A non-canonical name can distinguish replacements of an opaque
		// ID, but must never establish a replication relationship.
		identity.RawName = inventoryName(name)
	}
	return identity, nil
}

func (z ZoneIdentity) Equal(other ZoneIdentity) bool {
	return z.Object == other.Object && z.Apex == other.Apex && z.RawName == other.RawName &&
		z.Kind == other.Kind && sameTransfer(z.Transfer, other.Transfer)
}

// Restrict matching to unambiguous ASCII labels. Escaped names, truncated
// display names and the inventory fallback cannot establish a relationship.
func inventoryApex(name string) string {
	if name == "." {
		return name
	}
	if strings.EqualFold(name, "unknown") {
		return ""
	}
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 {
		return ""
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return ""
		}
		for _, c := range label {
			valid := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !valid {
				return ""
			}
		}
	}
	return strings.ToLower(name) + "."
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
		target := authz.ResourceTarget{Parent: db.ServerParent(serverID), ItemID: metadata.ID}
		if !target.Valid() {
			return ZonePage{}, connector.ErrMalformed
		}
		role := cmp.Or(scope.roles[authz.Item(scope.environmentID, target)], inheritedRole)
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
		if !ok || !authz.ValidItemID(after) {
			return ZonePage{}, ErrServerInput
		}
	}

	roles := make(map[string]authz.Relation)
	for resource, role := range scope.roles {
		if resource.Kind == authz.ResourceItem && resource.Parent == db.ServerParent(serverID) && resource.ItemID > after && role != "" {
			roles[resource.ItemID] = role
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
			DNSSEC: metadata.DNSSEC, DNSSECUnavailable: metadata.DNSSECUnavailable, Transfer: metadata.Transfer,
		},
		Role: role,
	}
}
