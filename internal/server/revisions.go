package server

import (
	"context"
	"encoding/base64"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

// Bind both browser revisions and in-flight reads to the same effective scope.
// A zone with the inherited role adds no access. JSON sorts the zone keys.
func (scope readScope) overrides() map[uuid.UUID]map[string]authz.Relation {
	zones := make(map[uuid.UUID]map[string]authz.Relation)
	for path, role := range scope.roles {
		if path.Kind != authz.ResourceZone || role == scope.serverRole(path.ServerID) {
			continue
		}
		if zones[path.ServerID] == nil {
			zones[path.ServerID] = make(map[string]authz.Relation)
		}
		zones[path.ServerID][path.ZoneID] = role
	}
	return zones
}

func (s *Service) ZoneContext(row db.ServerRecord, id string) (string, error) {
	return s.revision("dns-zone-v1", row.EnvironmentID, row.ID, row.ProviderID, row.ConfigurationUpdatedAt.UnixMicro(), id)
}

func (s *Service) revision(purpose string, inputs ...any) (string, error) {
	data, err := json.Marshal(inputs)
	if err != nil {
		return "", err
	}
	mac, err := s.masterKey.KeyedDigest(purpose, data)
	return base64.RawURLEncoding.EncodeToString(mac), err
}

func (s *Service) scopeRevision(actor authz.Principal, row db.ServerRecord, scope readScope, zones map[string]authz.Relation, states map[string][]byte) (string, error) {
	key := zoneGrantRevisionKey(row.ProviderID, row.TargetKey)
	return s.revision("server-scope-v1", actor, row.EnvironmentID, row.ID, key, states[key],
		scope.serverRole(row.ID), zones, scope.ceilings[uuid.Nil], scope.ceilings[row.ID])
}

// Read revisions in bulk so a server page costs the same number of queries
// regardless of its size.
func (s *Service) describeServers(ctx context.Context, actor authz.Principal, scope readScope, rows []db.ServerRecord) ([]Server, error) {
	items := make([]Server, len(rows))
	if len(rows) == 0 {
		return items, nil
	}
	ids := make([]uuid.UUID, len(rows))
	keys := make([]string, len(rows))
	for i, r := range rows {
		ids[i], keys[i] = r.ID, zoneGrantRevisionKey(r.ProviderID, r.TargetKey)
	}
	states, err := s.store.LoadStates(ctx, keys...)
	if err != nil {
		return nil, err
	}
	inventory, err := s.store.InventoryRevisions(ctx, ids)
	if err != nil {
		return nil, err
	}
	zones := scope.overrides()
	for i, r := range rows {
		work, ok := inventory[r.ID]
		if !ok {
			return nil, ErrServerNotFound
		}
		item := s.serverFromRecord(r)
		item.Role = scope.serverRole(r.ID)
		item.ScopeRevision, err = s.scopeRevision(actor, r, scope, zones[r.ID], states)
		if err != nil {
			return nil, err
		}
		item.InventoryRevision, err = s.revision("server-inventory-v1", r.EnvironmentID, r.ID, r.ConfigurationUpdatedAt.UnixMicro(), work.Generation, work.Suppressed)
		if err != nil {
			return nil, err
		}
		items[i] = item
	}
	return items, nil
}
