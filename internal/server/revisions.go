package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

// Bind both browser revisions and in-flight reads to the same effective scope.
// A zone with the inherited role adds no access. JSON sorts the zone keys.
func (scope readScope) overrides() map[uuid.UUID]map[string]authz.Relation {
	zones := make(map[uuid.UUID]map[string]authz.Relation)
	for path, role := range scope.roles {
		if path.Kind != authz.ResourceItem || path.Parent.Kind != db.ServerKind || role == scope.serverRole(path.Parent.ID) {
			continue
		}
		if zones[path.Parent.ID] == nil {
			zones[path.Parent.ID] = make(map[string]authz.Relation)
		}
		zones[path.Parent.ID][path.ItemID] = role
	}
	return zones
}

func (s *Service) ZoneContext(row db.ServerRecord, id, stamp string) (string, error) {
	return s.revision("dns-zone-v1", row.EnvironmentID, row.ID, row.ProviderID, row.ConfigurationUpdatedAt.UnixMicro(), id, stamp)
}

func (s *Service) revision(purpose string, inputs ...any) (string, error) {
	data, err := json.Marshal(inputs)
	if err != nil {
		return "", err
	}
	mac, err := s.masterKey.KeyedDigest(purpose, data)
	return base64.RawURLEncoding.EncodeToString(mac), err
}

func (s *Service) scopeRevision(actor authz.Principal, row db.ServerRecord, scope readScope, zones map[string]authz.Relation) (string, error) {
	return s.revision("server-scope-v1", actor, row.EnvironmentID, row.ID,
		scope.serverRole(row.ID), zones, scope.ceilings[db.ParentRef{}], scope.ceilings[db.ServerParent(row.ID)])
}

// Read revisions in bulk so a server page costs the same number of queries
// regardless of its size.
func (s *Service) describeServers(ctx context.Context, actor authz.Principal, scope readScope, rows []db.ServerRecord) ([]Server, error) {
	items := make([]Server, len(rows))
	if len(rows) == 0 {
		return items, nil
	}
	ids := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	inventory, err := s.store.InventoryRevisions(ctx, ids)
	if err != nil {
		return nil, err
	}
	zones := scope.overrides()
	// Listener addresses are owner-only. Administrators only need the
	// resulting permission, computed once for the whole page.
	owner := scope.role == authz.RelationOwner
	if owner && actor.UsesPersonalCredential() {
		err := s.authorizer.Authorize(ctx, actor, authz.RelationOwner, authz.Environment(scope.environmentID))
		if err != nil && !errors.Is(err, authz.ErrForbidden) {
			return nil, err
		}
		owner = err == nil
	}
	admin := func(r db.ServerRecord) bool {
		role := scope.serverRole(r.ID)
		return role == authz.RelationAdmin || role == authz.RelationOwner
	}
	listeners := make(map[uuid.UUID]bool)
	if !owner && slices.ContainsFunc(rows, admin) {
		addresses, err := s.store.TransferListeners(ctx, scope.environmentID, ids)
		if err != nil {
			return nil, err
		}
		for _, listener := range addresses {
			listeners[listener.ServerID] = true
		}
	}
	for i, r := range rows {
		work, ok := inventory[r.ID]
		if !ok {
			return nil, ErrServerNotFound
		}
		item := s.serverFromRecord(r)
		item.Role = scope.serverRole(r.ID)
		item.CanRemove = admin(r) && (owner || len(r.Members) == 0 && !listeners[r.ID])
		item.ScopeRevision, err = s.scopeRevision(actor, r, scope, zones[r.ID])
		if err != nil {
			return nil, err
		}
		if item.Role != "" {
			item.InventoryRevision, err = s.revision("server-inventory-v1", r.EnvironmentID, r.ID, r.ConfigurationUpdatedAt.UnixMicro(), work.Revision, work.Suppressed)
		}
		if err != nil {
			return nil, err
		}
		items[i] = item
	}
	return items, nil
}
