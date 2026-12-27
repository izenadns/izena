package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"net/url"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
)

type serverTestStore struct {
	Store
	zoneStamp      string
	zoneDeleting   bool
	listeners      []db.TransferListener
	inventory      db.InventoryRevision
	pendingDeletes []db.PendingZone
	records        map[uuid.UUID]db.ServerRecord
	states         map[string][]byte
	created        int
	deleted        int
	updated        int
	metadata       int
	diagnostics    int
	createErr      error
	deleteErr      error
	updateErr      error
	updateHook     func(db.ServerRecord)
	diagnosticsErr error
	byIDErr        error
	listCalls      int
}

func (s *serverTestStore) ZoneState(context.Context, uuid.UUID, string) (string, bool, error) {
	return s.zoneStamp, s.zoneDeleting, nil
}

func (s *serverTestStore) PendingZoneDeletions(context.Context, []uuid.UUID) ([]db.PendingZone, error) {
	return s.pendingDeletes, nil
}

func (s *serverTestStore) CheckZoneRead(context.Context, db.ZoneRead) error {
	panic("unexpected cached read")
}

func (s *serverTestStore) InventoryRevisions(_ context.Context, ids []uuid.UUID) (map[uuid.UUID]db.InventoryRevision, error) {
	states := make(map[uuid.UUID]db.InventoryRevision, len(ids))
	for _, id := range ids {
		states[id] = s.inventory
	}
	return states, nil
}

func (s *serverTestStore) LoadStates(_ context.Context, keys ...string) (map[string][]byte, error) {
	states := make(map[string][]byte, len(keys))
	for _, key := range keys {
		states[key] = s.states[key]
	}
	return states, nil
}

func (s *serverTestStore) SaveState(_ context.Context, key string, value []byte) error {
	if s.states == nil {
		s.states = make(map[string][]byte)
	}
	s.states[key] = value
	return nil
}

func (s *serverTestStore) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	return db.EnvironmentRecord{ID: id}, nil
}

func (s *serverTestStore) TransferListeners(context.Context, uuid.UUID, []uuid.UUID) ([]db.TransferListener, error) {
	return s.listeners, nil
}

func (s *serverTestStore) CreateServer(_ context.Context, record db.ServerRecord) (db.ServerRecord, error) {
	s.created++
	if s.createErr != nil {
		return db.ServerRecord{}, s.createErr
	}
	if s.records == nil {
		s.records = make(map[uuid.UUID]db.ServerRecord)
	}
	if _, ok := s.records[record.ID]; ok {
		return db.ServerRecord{}, db.ErrServerConflict
	}
	s.records[record.ID] = record
	return record, nil
}

func (s *serverTestStore) ServerByID(_ context.Context, id uuid.UUID) (db.ServerRecord, error) {
	if s.byIDErr != nil {
		return db.ServerRecord{}, s.byIDErr
	}
	record, ok := s.records[id]
	if !ok {
		return db.ServerRecord{}, db.ErrServerNotFound
	}
	return record, nil
}

func (s *serverTestStore) ServerRegistrationsByTarget(_ context.Context, providerID, targetKey string) ([]db.ServerRegistration, error) {
	var registrations []db.ServerRegistration
	for _, alias := range s.records {
		if alias.ProviderID == providerID && alias.TargetKey == targetKey {
			registrations = append(registrations, db.ServerRegistration{ID: alias.ID, EnvironmentID: alias.EnvironmentID})
		}
	}
	return registrations, nil
}

func (s *serverTestStore) ListServersByEnvironment(_ context.Context, environmentID uuid.UUID, allowedIDs []uuid.UUID, limit, offset int) ([]db.ServerRecord, int64, error) {
	s.listCalls++
	result := make([]db.ServerRecord, 0)
	for _, record := range s.records {
		if record.EnvironmentID == environmentID && (allowedIDs == nil || slices.Contains(allowedIDs, record.ID)) {
			result = append(result, record)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID.String() < result[j].ID.String() })
	if offset >= len(result) {
		return []db.ServerRecord{}, int64(len(result)), nil
	}
	end := offset + limit
	if limit == 0 || end > len(result) {
		end = len(result)
	}
	return result[offset:end], int64(len(result)), nil
}

func (s *serverTestStore) DeleteServer(_ context.Context, environmentID, id uuid.UUID) error {
	s.deleted++
	if s.deleteErr != nil {
		return s.deleteErr
	}
	record, ok := s.records[id]
	if !ok || record.EnvironmentID != environmentID {
		return db.ErrServerNotFound
	}
	delete(s.records, id)
	return nil
}

func (s *serverTestStore) UpdateServer(_ context.Context, record db.ServerRecord, expectedUpdatedAt, expectedConfigurationUpdatedAt time.Time, nameSet bool) (db.ServerRecord, error) {
	s.updated++
	if s.updateErr != nil {
		return db.ServerRecord{}, s.updateErr
	}
	if s.updateHook != nil {
		s.updateHook(record)
	}
	current, ok := s.records[record.ID]
	if !ok {
		return db.ServerRecord{}, db.ErrServerNotFound
	}
	if nameSet && !current.UpdatedAt.Equal(expectedUpdatedAt) || !current.ConfigurationUpdatedAt.Equal(expectedConfigurationUpdatedAt) {
		return db.ServerRecord{}, db.ErrServerChanged
	}
	if !nameSet {
		record.Name = current.Name
	}
	record.DiscoveredDaemonType = nil
	record.DiscoveredVersion = nil
	record.LastTestStatus = nil
	record.LastTestCode = nil
	record.LastTestedAt = nil
	s.records[record.ID] = record
	return record, nil
}

func (s *serverTestStore) UpdateServerName(_ context.Context, record db.ServerRecord) (db.ServerRecord, error) {
	s.metadata++
	if s.updateErr != nil {
		return db.ServerRecord{}, s.updateErr
	}
	if s.updateHook != nil {
		s.updateHook(record)
	}
	current, ok := s.records[record.ID]
	if !ok {
		return db.ServerRecord{}, db.ErrServerNotFound
	}
	current.Name = record.Name
	current.UpdatedAt = record.UpdatedAt
	s.records[record.ID] = current
	return current, nil
}

func (s *serverTestStore) UpdateServerDiagnostics(_ context.Context, record db.ServerRecord, expected db.ServerDiagnosticsRevision) (db.ServerRecord, error) {
	s.diagnostics++
	if s.diagnosticsErr != nil {
		return db.ServerRecord{}, s.diagnosticsErr
	}
	current, ok := s.records[record.ID]
	if !ok {
		return db.ServerRecord{}, db.ErrServerChanged
	}
	if expected.CatalogRevision != nil && *expected.CatalogRevision != s.inventory {
		return db.ServerRecord{}, db.ErrServerChanged
	}
	if !current.ConfigurationUpdatedAt.Equal(expected.ConfigurationUpdatedAt) {
		return db.ServerRecord{}, db.ErrServerChanged
	}
	if expected.MatchLastTestedAt && ((current.LastTestedAt == nil) != (expected.LastTestedAt == nil) || current.LastTestedAt != nil && !current.LastTestedAt.Equal(*expected.LastTestedAt)) {
		return db.ServerRecord{}, db.ErrServerChanged
	}
	current.Members = record.Members
	current.StorageConfirmed = record.StorageConfirmed
	current.DiscoveredDaemonType = record.DiscoveredDaemonType
	current.DiscoveredVersion = record.DiscoveredVersion
	current.LastTestStatus = record.LastTestStatus
	current.LastTestCode = record.LastTestCode
	current.LastTestedAt = record.LastTestedAt
	if record.UpdatedAt.After(current.UpdatedAt) {
		current.UpdatedAt = record.UpdatedAt
	}
	s.records[record.ID] = current
	return current, nil
}

type serverTestAuthorizer struct {
	activeErr   error
	manageErr   error
	viewErr     error
	hiddenErr   error
	zoneReadErr error
	onZoneRead  func()
	calls       *[]serverAuthorizationCall
}

func (a serverTestAuthorizer) Admit(ctx context.Context, _ authz.Principal) (context.Context, error) {
	return ctx, a.activeErr
}

func TestScopedZoneDiscoveryRejectsInactiveActors(t *testing.T) {
	actor := authz.ServiceAccount(uuid.New())
	environmentID, serverID := uuid.New(), uuid.New()
	relationships := &serverTestRelationships{roles: map[authz.Resource]authz.Relation{authz.Environment(environmentID): authz.RelationOwner}}
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{serverID: {ID: serverID, EnvironmentID: environmentID}}}
	service := newServerTestService(t, store, serverTestAuthorizer{activeErr: authz.ErrForbidden}, relationships)
	if _, err := service.List(t.Context(), actor, environmentID, 100, 0); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("server discovery for disabled actor = %v, want forbidden", err)
	}
	if _, err := service.Get(t.Context(), actor, environmentID, serverID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("server ancestor read for disabled actor = %v, want forbidden", err)
	}
	if _, err := service.ListZones(t.Context(), actor, environmentID, serverID, connector.PageInput{}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("server-zone discovery for disabled actor = %v, want forbidden", err)
	}
	if _, err := service.GetZone(t.Context(), actor, environmentID, serverID, "selected.example.", false); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("zone role for disabled actor = %v, want forbidden", err)
	}
}

type serverAuthorizationCall struct {
	relation authz.Relation
	resource authz.Resource
}

func (a serverTestAuthorizer) Authorize(_ context.Context, _ authz.Principal, relation authz.Relation, resource authz.Resource) error {
	if a.calls != nil {
		*a.calls = append(*a.calls, serverAuthorizationCall{relation: relation, resource: resource})
	}
	return a.manageErr
}

func (a serverTestAuthorizer) AuthorizeHidden(_ context.Context, _ authz.Principal, relation authz.Relation, resource authz.Resource) error {
	if a.calls != nil {
		*a.calls = append(*a.calls, serverAuthorizationCall{relation: relation, resource: resource})
	}
	if a.hiddenErr != nil {
		return a.hiddenErr
	}
	return a.viewErr
}

type serverTestLocker struct{ before, beforeRead func() }

func (l serverTestLocker) Lock(ctx context.Context, run func(context.Context) error) error {
	if l.before != nil {
		l.before()
	}
	return run(ctx)
}

type serverTestRelationships struct {
	roles      map[authz.Resource]authz.Relation
	readErr    error
	roleReads  int
	scopeReads int
	remove     func(context.Context) error
}

func (r *serverTestRelationships) DeleteResourceGrants(ctx context.Context, _ ...authz.Resource) (bool, error) {
	if r.remove == nil {
		return false, nil
	}
	return true, r.remove(ctx)
}

func (r *serverTestRelationships) ResourceRole(_ context.Context, _ authz.Principal, resource authz.Resource, _ ...authz.Relation) (authz.Relation, error) {
	r.roleReads++
	role := r.roles[resource]
	if role == "" && resource.Kind == authz.ResourceParent {
		role = r.roles[authz.Environment(resource.EnvironmentID)]
	}
	return role, r.readErr
}

type serverTestScopedRelationships struct {
	serverTestRelationships
	grants map[authz.Resource]authz.Relation
}

func (r *serverTestScopedRelationships) ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	r.scopeReads++
	return r.grants, nil
}

func TestEnvironmentOwnerReadsIgnoreScopedDiscoveryFailure(t *testing.T) {
	environmentID := uuid.New()
	actor := authz.User(uuid.New())
	relationships := &serverTestFailingScopedRelationships{
		serverTestRelationships: serverTestRelationships{roles: map[authz.Resource]authz.Relation{authz.Environment(environmentID): authz.RelationOwner}},
	}
	client := &serverTestZoneClient{zones: []connector.Zone{{ID: "selected.example."}, {ID: "sibling.example."}}}
	service := newServerTestService(t, &serverTestStore{}, serverTestAuthorizer{}, relationships, testProviderForClient(client))
	created, err := service.Create(t.Context(), actor, environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "test-key"))
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.List(t.Context(), actor, environmentID, 100, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Role != authz.RelationOwner {
		t.Errorf("List() = %+v, %v; want the owned server", page, err)
	}
	value, err := service.Get(t.Context(), actor, environmentID, created.ID)
	if err != nil || value.ID != created.ID || value.Role != authz.RelationOwner {
		t.Errorf("Get() = %+v, %v; want the owned server", value, err)
	}
	zones, err := service.ListZones(t.Context(), actor, environmentID, created.ID, connector.PageInput{})
	if err != nil || len(zones.Items) != len(client.zones) {
		t.Errorf("ListZones() = %+v, %v; want all owned zones", zones, err)
	}
	for _, zone := range zones.Items {
		if zone.Role != authz.RelationOwner {
			t.Errorf("zone %s role = %q; want owner", zone.ID, zone.Role)
		}
	}
	if relationships.scopeReads != 0 {
		t.Fatalf("owner reads enumerated scoped grants %d times", relationships.scopeReads)
	}
}

func TestServerListFiltersScopedAncestorsBeforePagination(t *testing.T) {
	environmentID := uuid.New()
	store := &serverTestStore{records: make(map[uuid.UUID]db.ServerRecord)}
	ids := make([]uuid.UUID, 1105)
	for index := range ids {
		id := uuid.MustParse(fmt.Sprintf("00000000-0000-0000-0000-%012d", index+1))
		ids[index] = id
		store.records[id] = db.ServerRecord{ID: id, EnvironmentID: environmentID, Name: "server"}
	}
	detached := authz.Parent(environmentID, db.ServerParent(uuid.New()))
	relationships := &serverTestScopedRelationships{grants: map[authz.Resource]authz.Relation{
		authz.Item(environmentID, authz.ResourceTarget{Parent: db.ServerParent(ids[1003]), ItemID: "selected.example."}): authz.RelationOperator,
		authz.Parent(environmentID, db.ServerParent(ids[1104])):                                                          authz.RelationViewer,
		detached: authz.RelationViewer,
	}}
	service := newServerTestService(t, store, serverTestAuthorizer{hiddenErr: authz.ErrNotFound}, relationships)
	page, err := service.List(t.Context(), authz.User(uuid.New()), environmentID, 1, 1)
	if err != nil || page.Total != 2 || len(page.Items) != 1 || page.Items[0].ID != ids[1104] {
		t.Fatalf("List(scoped, offset=1) = %+v, %v; want second authorized server and total 2", page, err)
	}
	if store.listCalls != 1 {
		t.Fatalf("server page reads = %d; want one filtered page", store.listCalls)
	}
	relationships.grants = map[authz.Resource]authz.Relation{detached: authz.RelationViewer}
	if _, err := service.List(t.Context(), authz.User(uuid.New()), environmentID, 1, 0); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("List(detached scopes only) = %v; want hidden", err)
	}
	relationships.roles = map[authz.Resource]authz.Relation{authz.Environment(environmentID): authz.RelationViewer}
	store.listCalls = 0
	page, err = service.List(t.Context(), authz.User(uuid.New()), environmentID, 1, 1104)
	if err != nil || page.Total != 1105 || len(page.Items) != 1 || page.Items[0].ID != ids[1104] || store.listCalls != 1 {
		t.Fatalf("List(broad role) = %+v, %v, store reads=%d; want direct final page", page, err, store.listCalls)
	}
}

func TestServerHierarchyReadsPreserveScopeAndOperationBoundaries(t *testing.T) {
	environmentID, selectedID, siblingID := uuid.New(), uuid.New(), uuid.New()
	actor := authz.User(uuid.New())
	for _, test := range []struct {
		name        string
		environment authz.Relation
		server      authz.Relation
		zone        authz.Relation
		wantRole    authz.Relation
		wantTotal   int64
	}{
		{name: "environment", environment: authz.RelationViewer, wantRole: authz.RelationViewer, wantTotal: 2},
		{name: "server", server: authz.RelationOperator, wantRole: authz.RelationOperator, wantTotal: 1},
		{name: "zone", zone: authz.RelationAdmin, wantTotal: 1},
		{name: "environment and stronger zone", environment: authz.RelationViewer, zone: authz.RelationAdmin, wantRole: authz.RelationViewer, wantTotal: 2},
		{name: "server and stronger zone", server: authz.RelationViewer, zone: authz.RelationAdmin, wantRole: authz.RelationViewer, wantTotal: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{
				selectedID: {ID: selectedID, EnvironmentID: environmentID, Name: "Selected"},
				siblingID:  {ID: siblingID, EnvironmentID: environmentID, Name: "Sibling"},
			}}
			relationships := &serverTestScopedRelationships{
				serverTestRelationships: serverTestRelationships{roles: map[authz.Resource]authz.Relation{authz.Environment(environmentID): test.environment}},
				grants:                  map[authz.Resource]authz.Relation{},
			}
			if test.server != "" {
				server := authz.Parent(environmentID, db.ServerParent(selectedID))
				relationships.roles[server] = test.server
				relationships.grants[server] = test.server
			}
			if test.zone != "" {
				zone := authz.Item(environmentID, authz.ResourceTarget{Parent: db.ServerParent(selectedID), ItemID: "selected.example."})
				relationships.grants[zone] = test.zone
			}
			// Operation admission deliberately denies all requests. Metadata
			// visibility must neither need nor replace that authorization.
			service := newServerTestService(t, store, serverTestAuthorizer{manageErr: authz.ErrForbidden, hiddenErr: authz.ErrNotFound}, relationships)
			page, err := service.List(t.Context(), actor, environmentID, 100, 0)
			if err != nil || page.Total != test.wantTotal || len(page.Items) != int(test.wantTotal) {
				t.Fatalf("List() = %+v, %v; want total %d", page, err, test.wantTotal)
			}
			value, err := service.Get(t.Context(), actor, environmentID, selectedID)
			if err != nil || value.ID != selectedID || value.Role != test.wantRole {
				t.Fatalf("Get(selected) = %+v, %v; want role %q", value, err, test.wantRole)
			}
			for _, item := range page.Items {
				if item.ID == selectedID && (item.ScopeRevision == "" || item.ScopeRevision != value.ScopeRevision || item.InventoryRevision != value.InventoryRevision) {
					t.Fatal("list and detail disagree on the active server revisions")
				}
			}
			if test.wantTotal == 1 {
				if _, err := service.Get(t.Context(), actor, environmentID, siblingID); !errors.Is(err, authz.ErrNotFound) {
					t.Fatalf("Get(sibling) = %v; want hidden", err)
				}
			}
			if err := service.WithZoneWrite(t.Context(), actor, environmentID, selectedID, "", authz.RelationOwner, nil); !errors.Is(err, authz.ErrForbidden) {
				t.Fatalf("WithZoneWrite() = %v; operation admission must remain authoritative", err)
			}
			name := "Updated"
			if _, err := service.Update(t.Context(), actor, environmentID, selectedID, UpdateInput{Name: &name}); !errors.Is(err, authz.ErrNotFound) || store.updated != 0 {
				t.Fatalf("Update() = %v, writes=%d; want denied before a write", err, store.updated)
			}
			relationships.roles = nil
			relationships.grants = nil
			if _, err := service.Get(t.Context(), actor, environmentID, selectedID); !errors.Is(err, authz.ErrNotFound) {
				t.Fatalf("Get(revoked ancestor) = %v; want hidden", err)
			}
		})
	}
}

type serverTestFailingScopedRelationships struct {
	serverTestRelationships
}

func (r *serverTestFailingScopedRelationships) ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	r.scopeReads++
	return nil, authz.ErrAuthorizationStore
}

func TestServerHierarchyReadsFailClosedOnAuthorizationDependencyFailure(t *testing.T) {
	relationships := &serverTestRelationships{readErr: authz.ErrAuthorizationStore}
	environmentID, serverID := uuid.New(), uuid.New()
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{serverID: {ID: serverID, EnvironmentID: environmentID}}}
	service := newServerTestService(t, store, serverTestAuthorizer{zoneReadErr: authz.ErrAuthorizationStore}, relationships)
	if _, err := service.List(t.Context(), authz.User(uuid.New()), environmentID, 100, 0); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("List() = %v; want dependency failure", err)
	}
	if _, err := service.Get(t.Context(), authz.User(uuid.New()), environmentID, serverID); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("Get() = %v; want dependency failure", err)
	}
	if zones, err := service.ListZones(t.Context(), authz.User(uuid.New()), environmentID, serverID, connector.PageInput{}); !errors.Is(err, authz.ErrAuthorizationStore) || zones.Items != nil {
		t.Fatalf("ListZones() = %+v, %v; want dependency failure without data", zones, err)
	}
	if _, err := service.GetZone(t.Context(), authz.User(uuid.New()), environmentID, serverID, "selected.example.", false); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("GetZone() = %v; want dependency failure", err)
	}
}

type testObservations func(db.ServerRecord, []Zone)

func (testObservations) ObserveZone(context.Context, db.ServerRecord, string, uuid.UUID, *Zone) error {
	return nil
}
func (o testObservations) ObservePage(_ context.Context, row db.ServerRecord, zones []Zone) error {
	if o != nil {
		o(row, zones)
	}
	return nil
}

func newServerTestService(t *testing.T, store Store, auth authorizer, relationships serverRelationships, providers ...connector.Provider) *Service {
	t.Helper()
	key, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatalf("NewMasterKey() error = %v", err)
	}
	if len(providers) == 0 {
		providers = []connector.Provider{testProviderForClient(&serverTestClient{profile: connector.Profile{DaemonType: "Authoritative", Version: "5.0.0"}})}
	}
	service, err := NewService(store, auth, relationships, serverTestLocker{}, key, key, registryWithTestProvider(t, providers...), testObservations(nil))
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return service
}

func (l serverTestLocker) WithResourceAccess(ctx context.Context, _ authz.Principal, check func(context.Context) error) error {
	if l.beforeRead != nil {
		l.beforeRead()
	}
	return check(authz.FreshRead(ctx))
}

func (*serverTestStore) DNSWriteCapacity() int { return 1 }
func (*serverTestStore) FindZoneRead(context.Context, uuid.UUID, string, string) (db.ZoneRead, error) {
	return db.ZoneRead{}, nil
}
func (*serverTestStore) ClaimZoneRead(context.Context, db.ZoneRead) (db.ZoneRead, error) {
	return db.ZoneRead{}, nil
}
func (*serverTestStore) InvalidateZoneReads(context.Context, uuid.UUID, string) error { return nil }

type serverTestClient struct {
	connector.Client
	profile connector.Profile
	err     error
	calls   int
}

type serverTestZoneClient struct {
	serverTestClient
	zones          []connector.Zone
	zoneReads      int
	metadataReads  int
	existenceReads atomic.Int32
	pageInputs     []connector.PageInput
	nextCursor     string
}

func (c *serverTestZoneClient) ListZonesPage(_ context.Context, input connector.PageInput) (connector.Page[connector.ZoneMetadata], error) {
	c.zoneReads++
	c.pageInputs = append(c.pageInputs, input)
	if c.err != nil {
		return connector.Page[connector.ZoneMetadata]{}, c.err
	}
	page := connector.Page[connector.ZoneMetadata]{NextCursor: c.nextCursor}
	for _, zone := range c.zones {
		page.Items = append(page.Items, testZoneMetadata(zone))
	}
	return page, nil
}

func testZoneMetadata(zone connector.Zone) connector.ZoneMetadata {
	return connector.ZoneMetadata{
		ID: zone.ID, Name: zone.Name, Kind: zone.Kind, Serial: zone.Serial,
		DNSSEC: zone.DNSSEC, DNSSECUnavailable: zone.DNSSECUnavailable,
	}
}

func (c *serverTestZoneClient) GetZone(context.Context, string) (connector.Zone, error) {
	return connector.Zone{}, nil
}

func (c *serverTestZoneClient) GetZoneMetadata(_ context.Context, id string) (connector.ZoneMetadata, error) {
	c.metadataReads++
	if c.err != nil {
		return connector.ZoneMetadata{}, c.err
	}
	for _, zone := range c.zones {
		if zone.ID == id {
			return testZoneMetadata(zone), nil
		}
	}
	return connector.ZoneMetadata{}, connector.ErrNotFound
}

func (c *serverTestZoneClient) CheckZoneExists(_ context.Context, id string) error {
	c.existenceReads.Add(1)
	if c.err != nil {
		return c.err
	}
	for _, zone := range c.zones {
		if zone.ID == id {
			return nil
		}
	}
	return connector.ErrNotFound
}

func (c *serverTestZoneClient) GetRRset(context.Context, string, string, string) (connector.RRset, error) {
	return connector.RRset{}, nil
}

type zoneReadClient struct {
	serverTestClient
	connector.IndividualRecordOperations
	model connector.RecordModel
	reads int
}

func (c *zoneReadClient) GetZone(_ context.Context, id string) (connector.Zone, error) {
	c.reads++
	return connector.Zone{ID: id, RRsets: []connector.RRset{}, Capabilities: &connector.ZoneCapabilities{RecordModel: c.model}}, nil
}

func (c *zoneReadClient) GetZoneMetadata(context.Context, string) (connector.ZoneMetadata, error) {
	c.reads++
	return connector.ZoneMetadata{}, connector.ErrNotFound
}

func (*zoneReadClient) ListRecords(context.Context, string) ([]connector.IndividualRecord, error) {
	return []connector.IndividualRecord{{ID: "opaque-id"}}, nil
}

func testZoneReader(t *testing.T, store Store, client *zoneReadClient, authorizer serverTestAuthorizer) (*Service, read) {
	t.Helper()
	s := newServerTestService(t, store, authorizer, &serverTestRelationships{}, testProviderForClient(client))
	r := zoneRequest(authz.User(uuid.New()), uuid.New(), uuid.Nil, "example.test.")
	saved, err := s.Create(t.Context(), r.Actor, r.EnvironmentID, fixtureCreate("fixture", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatal(err)
	}
	r.Parent.ID = saved.ID
	return s, r
}

func TestGetZoneFollowsTheRecordModel(t *testing.T) {
	client := &zoneReadClient{model: connector.RecordModelRRsets}
	s, r := testZoneReader(t, &serverTestStore{}, client, serverTestAuthorizer{})
	zone, err := s.GetZone(t.Context(), r.Actor, r.EnvironmentID, r.Parent.ID, r.ItemID, false)
	if err != nil || zone.ID != r.ItemID || zone.Records != nil || zone.RRsets == nil {
		t.Fatalf("empty RRset zone = %+v, %v", zone, err)
	}
	client.model = connector.RecordModelIndividual
	zone, err = s.GetZone(t.Context(), r.Actor, r.EnvironmentID, r.Parent.ID, r.ItemID, false)
	if err != nil || len(zone.Records) != 1 || zone.Records[0].ID != "opaque-id" {
		t.Fatalf("read-only individual records = %+v, %v", zone, err)
	}
}

func TestLiveZoneReadRechecksTargetAtDelivery(t *testing.T) {
	for _, test := range []struct {
		name        string
		metadata    bool
		change      func(*serverTestStore, *db.ServerRecord)
		wantChanged bool
	}{
		{"deletion started", false, func(s *serverTestStore, _ *db.ServerRecord) { s.zoneDeleting = true }, true},
		{"zone recreated", false, func(s *serverTestStore, _ *db.ServerRecord) { s.zoneStamp = uuid.NewString() }, true},
		{"serving endpoint readmitted", false, func(_ *serverTestStore, row *db.ServerRecord) { row.Members[0].RouteRevision++ }, true},
		{"other endpoint readmitted", false, func(_ *serverTestStore, row *db.ServerRecord) { row.Members[1].RouteRevision++ }, false},
		{"absent on old route", true, func(_ *serverTestStore, row *db.ServerRecord) { row.Members[0].RouteRevision++ }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, client := &serverTestStore{}, &zoneReadClient{model: connector.RecordModelRRsets}
			var row db.ServerRecord
			auth := serverTestAuthorizer{onZoneRead: func() {
				if client.reads > 0 {
					row.Members = slices.Clone(row.Members)
					test.change(store, &row)
					store.records[row.ID] = row
				}
			}}
			s, r := testZoneReader(t, store, client, auth)
			row = store.records[r.Parent.ID]
			row.StorageConfirmed, row.LastTestStatus = true, new("passed")
			row.Members = []db.ServerEndpoint{row.Endpoint(), {ID: uuid.New(), LastTestStatus: new("passed")}}
			store.records[r.Parent.ID] = row
			var detail *zoneDetail
			if !test.metadata {
				detail = &zoneDetail{}
			}
			zone, err := s.browseZone(t.Context(), r, detail)
			if test.wantChanged {
				if !errors.Is(err, ErrServerChanged) || zone.ZoneContext != "" {
					t.Fatalf("obsolete read returned a result: %v", err)
				}
			} else if err != nil || zone.ZoneContext == "" {
				t.Fatalf("unrelated endpoint invalidated live result: %v", err)
			}
		})
	}
}

func (*serverTestClient) Capabilities(context.Context) (connector.ServerCapabilities, error) {
	return connector.ServerCapabilities{Provider: "fixture"}, nil
}

func (c *serverTestClient) Probe(context.Context) (connector.Profile, error) {
	c.calls++
	return c.profile, c.err
}

func TestZoneWriteChecksOwnershipBeforeResolvingServer(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{
		serverID: {ID: serverID, EnvironmentID: uuid.New()},
	}}
	var calls []serverAuthorizationCall
	authorizer := serverTestAuthorizer{manageErr: authz.ErrForbidden, calls: &calls}
	service := newServerTestService(t, store, authorizer, &serverTestRelationships{})
	actor := authz.User(uuid.New())
	if err := service.WithZoneWrite(t.Context(), actor, environmentID, serverID, "", authz.RelationOwner, nil); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("denied owner request = %v, want forbidden", err)
	}
	service.authorizer = serverTestAuthorizer{calls: &calls}
	if err := service.WithZoneWrite(t.Context(), actor, environmentID, serverID, "", authz.RelationOwner, nil); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("server linked to a different environment = %v, want not found", err)
	}
	want := serverAuthorizationCall{authz.RelationOwner, authz.Environment(environmentID)}
	if !slices.Equal(calls, []serverAuthorizationCall{want, want}) {
		t.Fatalf("authorization calls = %v, want one owner check per request", calls)
	}
}

func TestZoneTargetValidationReadsOnlyRequestedServers(t *testing.T) {
	store := &serverTestStore{records: make(map[uuid.UUID]db.ServerRecord)}
	client := &serverTestZoneClient{
		serverTestClient: serverTestClient{profile: connector.Profile{DaemonType: "Authoritative", Version: "5.0.0"}},
		zones:            []connector.Zone{{ID: "opaque/zone?one"}, {ID: "second.example."}},
	}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{}, testProviderForClient(client))
	environmentID := uuid.New()
	created, err := service.Create(t.Context(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(t.Context(), authz.User(uuid.New()), environmentID, fixtureCreate("unrelated", "https://unrelated.example.test", "localhost", "secret")); err != nil {
		t.Fatal(err)
	}
	service.registry = registryWithTestProvider(t, testProvider(func(config connector.ConnectionConfig) (connector.Client, error) {
		if config.ConnectionID != created.ID.String() {
			t.Fatal("validation contacted an unrelated server")
		}
		return client, nil
	}))
	targets := []authz.ResourceTarget{{Parent: db.ServerParent(created.ID), ItemID: "opaque/zone?one"}, {Parent: db.ServerParent(created.ID), ItemID: "second.example."}}
	exists := func(environmentID uuid.UUID, targets []authz.ResourceTarget) (bool, error) {
		validation, err := service.PrepareTargets(t.Context(), authz.User(uuid.New()), authz.RelationAdmin, environmentID, targets)
		if err != nil {
			return false, err
		}
		if ok, err := validation.Validate(t.Context()); !ok || err != nil {
			return false, err
		}
		return validation.Current(t.Context())
	}
	foreign := targets[0]
	foreign.Parent.Kind = "other"
	if found, err := exists(environmentID, []authz.ResourceTarget{foreign}); found || !errors.Is(err, access.ErrInvalid) || store.listCalls != 0 || client.existenceReads.Load() != 0 {
		t.Fatalf("unrelated parent kind reached the DNS catalog: %t, %v", found, err)
	}
	found, err := exists(environmentID, targets)
	if err != nil || !found || store.listCalls != 2 || client.zoneReads != 0 || client.metadataReads != 0 || client.existenceReads.Load() != 2 {
		t.Fatalf("requested zones = %t, %v, registration reads=%d, zone reads=%d, existence reads=%d", found, err, store.listCalls, client.zoneReads, client.existenceReads.Load())
	}
	store.pendingDeletes = []db.PendingZone{{ServerID: created.ID, ZoneID: targets[0].ItemID}}
	if found, err := exists(environmentID, targets); found || !errors.Is(err, access.ErrTargetsChanged) || client.existenceReads.Load() != 2 {
		t.Fatalf("grant during interrupted write = %t, %v", found, err)
	}
	if found, err := exists(environmentID, targets[1:]); !found || err != nil {
		t.Fatalf("grant for an unrelated zone = %t, %v", found, err)
	}
	store.pendingDeletes = nil
	targets[0].ItemID = "missing.example."
	if exists, err := exists(environmentID, targets); err != nil || exists {
		t.Fatalf("missing zone = %t, %v", exists, err)
	}
	if exists, err := exists(uuid.New(), targets); !errors.Is(err, access.ErrInvalid) || exists {
		t.Fatalf("cross-environment server = %t, %v", exists, err)
	}
	failed := store.records[created.ID]
	status := "failed"
	failed.LastTestStatus = &status
	store.records[created.ID] = failed
	reads := client.existenceReads.Load()
	targets[0].ItemID = "opaque/zone?one"
	if exists, err := exists(environmentID, targets); err != nil || !exists {
		t.Fatalf("recovered server with failed diagnostics = %t, %v", exists, err)
	}
	if client.zoneReads != 0 || client.metadataReads != 0 || client.existenceReads.Load() != reads+2 {
		t.Fatal("failed diagnostics prevented current zone verification")
	}
	client.err = &connector.Error{Kind: connector.ErrAuthentication}
	if exists, err := exists(environmentID, targets); !errors.Is(err, connector.ErrAuthentication) || exists {
		t.Fatalf("live authentication failure = %t, %v", exists, err)
	}
	client.err = nil
	reads = client.existenceReads.Load()
	if exists, err := exists(environmentID, targets[:1]); err != nil || !exists {
		t.Fatalf("single target = %t, %v", exists, err)
	}
	if client.zoneReads != 0 || client.metadataReads != 0 || client.existenceReads.Load() != reads+1 {
		t.Fatal("single-target validation fetched the account-wide listing")
	}
	client.err = connector.ErrValidation
	if exists, err := exists(environmentID, targets[:1]); err != nil || exists {
		t.Fatalf("provider rejects the submitted ID = %t, %v", exists, err)
	}
}

func TestListZonesChecksScopeBeforeProviderObservationAndDelivery(t *testing.T) {
	store := &serverTestStore{records: make(map[uuid.UUID]db.ServerRecord)}
	environmentID := uuid.New()
	zoneID := "live.example."
	relationships := &serverTestScopedRelationships{}
	client := &serverTestZoneClient{
		serverTestClient: serverTestClient{profile: connector.Profile{DaemonType: "Authoritative", Version: "5.0.0"}},
		zones: []connector.Zone{
			{ID: zoneID, Name: zoneID, Kind: "native"},
			{ID: "hidden.example.", Name: "hidden.example.", Kind: "native"},
		},
	}
	service := newServerTestService(t, store, serverTestAuthorizer{}, relationships, testProviderForClient(client))
	created, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	zone := authz.Item(environmentID, authz.ResourceTarget{Parent: db.ServerParent(created.ID), ItemID: zoneID})
	relationships.grants = map[authz.Resource]authz.Relation{zone: authz.RelationAdmin}
	other, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("other", "https://other.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatal(err)
	}
	if zones, err := service.ListZones(context.Background(), authz.User(uuid.New()), environmentID, other.ID, connector.PageInput{}); !errors.Is(err, authz.ErrNotFound) || len(zones.Items) != 0 {
		t.Fatalf("same zone ID on another connection was visible: %+v, %v", zones, err)
	}
	for _, test := range []struct {
		name        string
		environment authz.Relation
		server      authz.Relation
		wantRoles   []authz.Relation
	}{
		{name: "exact zones", wantRoles: []authz.Relation{authz.RelationAdmin}},
		{name: "environment and stronger zone", environment: authz.RelationViewer, wantRoles: []authz.Relation{authz.RelationAdmin, authz.RelationViewer}},
		{name: "server and stronger zone", server: authz.RelationOperator, wantRoles: []authz.Relation{authz.RelationAdmin, authz.RelationOperator}},
		{name: "credential server administrator", server: authz.RelationAdmin, wantRoles: []authz.Relation{authz.RelationAdmin, authz.RelationAdmin}},
		{name: "environment administrator", environment: authz.RelationAdmin, wantRoles: []authz.Relation{authz.RelationAdmin, authz.RelationAdmin}},
		{name: "environment owner", environment: authz.RelationOwner, wantRoles: []authz.Relation{authz.RelationOwner, authz.RelationOwner}},
	} {
		t.Run(test.name, func(t *testing.T) {
			actor := authz.User(uuid.New())
			relationships.roles = map[authz.Resource]authz.Relation{authz.Environment(environmentID): test.environment}
			relationships.grants = map[authz.Resource]authz.Relation{zone: authz.RelationAdmin}
			wholeServerRole := test.environment
			if test.server != "" {
				actor.CredentialID = uuid.New()
				server := authz.Parent(environmentID, db.ServerParent(created.ID))
				relationships.roles[server] = test.server
				relationships.grants[server] = test.server
				wholeServerRole = test.server
			}
			relationships.roleReads, relationships.scopeReads, client.zoneReads, client.metadataReads = 0, 0, 0, 0
			values, err := service.ListZones(t.Context(), actor, environmentID, created.ID, connector.PageInput{})
			if err != nil || len(values.Items) != len(test.wantRoles) {
				t.Fatalf("ListZones() = %+v, %v; want %d authorized zones", values, err, len(test.wantRoles))
			}
			for index, role := range test.wantRoles {
				if values.Items[index].ID != client.zones[index].ID || values.Items[index].Role != role {
					t.Fatalf("zone %d = %+v; want %s at %s", index, values.Items[index], client.zones[index].ID, role)
				}
			}
			const checks = 4 // admission, provider execution, shared observation, delivery
			wantScopeReads := checks
			if wholeServerRole == authz.RelationAdmin || wholeServerRole == authz.RelationOwner {
				wantScopeReads = 0
			}
			if relationships.roleReads != checks || relationships.scopeReads != wantScopeReads {
				t.Fatalf("role reads = %d/%d; want %d/%d", relationships.roleReads, relationships.scopeReads, checks, wantScopeReads)
			}
			if wholeServerRole == "" && (client.zoneReads != 0 || client.metadataReads != 1) ||
				wholeServerRole != "" && (client.zoneReads != 1 || client.metadataReads != 0) {
				t.Fatalf("inventory/metadata reads = %d/%d for %q", client.zoneReads, client.metadataReads, wholeServerRole)
			}
		})
	}
}

func TestZoneReadsVerifyServerParentBeforeLoadingCredentials(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{
		serverID: {ID: serverID, EnvironmentID: uuid.New()},
	}}
	for _, role := range []authz.Relation{authz.RelationViewer, authz.RelationOwner} {
		relationships := &serverTestRelationships{roles: map[authz.Resource]authz.Relation{authz.Environment(environmentID): role}}
		service := newServerTestService(t, store, serverTestAuthorizer{}, relationships, testProvider(func(connector.ConnectionConfig) (connector.Client, error) {
			t.Fatal("constructed a provider client for a server in another environment")
			return nil, nil
		}))
		actor := authz.User(uuid.New())
		zones, err := service.ListZones(t.Context(), actor, environmentID, serverID, connector.PageInput{})
		if !errors.Is(err, ErrServerNotFound) || zones.Items != nil {
			t.Fatalf("ListZones(%s) = %+v, %v; want server not found", role, zones, err)
		}
		if _, err := service.GetZone(t.Context(), actor, environmentID, serverID, "selected.example.", false); !errors.Is(err, ErrServerNotFound) {
			t.Fatalf("GetZone(%s) = %v; want server not found", role, err)
		}
		if _, err := service.GetDNSSEC(t.Context(), actor, environmentID, serverID, "selected.example."); !errors.Is(err, ErrServerNotFound) {
			t.Fatalf("GetDNSSEC(%s) = %v; want server not found", role, err)
		}
	}
}

func testProviderForClient(client connector.Client) connector.Provider {
	return testProvider(func(connector.ConnectionConfig) (connector.Client, error) {
		return client, nil
	})
}

func TestCreateEncryptsCredentialAndReturnsSanitizedServer(t *testing.T) {
	store := &serverTestStore{}
	relationships := &serverTestRelationships{}
	var calls []serverAuthorizationCall
	service := newServerTestService(t, store, serverTestAuthorizer{calls: &calls}, relationships)
	environmentID := uuid.New()
	actor := authz.User(uuid.New())
	created, err := service.Create(context.Background(), actor, environmentID, fixtureCreate("primary", "https://dns.example.test/edge/", "localhost", "secret-api-key"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.CredentialConfigured != true || created.Settings["base_url"] != "https://dns.example.test/edge" {
		t.Fatalf("created server = %+v", created)
	}
	if len(store.records) != 1 {
		t.Fatalf("records = %d, want 1", len(store.records))
	}
	wantCheck := serverAuthorizationCall{relation: authz.RelationAdmin, resource: authz.Environment(environmentID)}
	if len(calls) == 0 || slices.ContainsFunc(calls, func(call serverAuthorizationCall) bool { return call != wantCheck }) {
		t.Fatalf("create authorization = %+v", calls)
	}
	for _, record := range store.records {
		if string(record.EncryptedSecrets["api_key"].Ciphertext) == "secret-api-key" {
			t.Fatal("API key was stored in plaintext")
		}
		key, _ := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
		plaintext, err := key.Decrypt(secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: record.EncryptedSecrets["api_key"].Nonce, Ciphertext: record.EncryptedSecrets["api_key"].Ciphertext}, secrets.ConnectionFieldAAD(record.ID.String(), "fixture-rrsets", "api_key"))
		if err != nil || string(plaintext) != "secret-api-key" {
			t.Fatalf("stored credential did not decrypt: %v", err)
		}
	}
}

func TestCreateReturnsPersistenceFailure(t *testing.T) {
	store := &serverTestStore{createErr: errors.New("database unavailable")}
	relationships := &serverTestRelationships{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, relationships)
	_, err := service.Create(context.Background(), authz.User(uuid.New()), uuid.New(), fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err == nil || !strings.Contains(err.Error(), "database unavailable") {
		t.Fatalf("Create() error = %v, want persistence failure", err)
	}
	if len(store.records) != 0 {
		t.Fatalf("records = %d after failed create, want 0", len(store.records))
	}
}

func TestCreateStoresInitialDiagnostics(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		status string
		code   string
	}{
		{name: "reachable", status: "passed", code: "ok"},
		{name: "unreachable", err: connector.ErrUnavailable, status: "failed", code: "unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &serverTestStore{
				diagnosticsErr: errors.New("diagnostics update unavailable"),
				byIDErr:        errors.New("database read unavailable"),
			}
			relationships := &serverTestRelationships{}
			probe := &serverTestClient{profile: connector.Profile{DaemonType: "Authoritative", Version: "5.0.0"}, err: test.err}
			service := newServerTestService(t, store, serverTestAuthorizer{}, relationships, testProviderForClient(probe))
			created, err := service.Create(t.Context(), authz.User(uuid.New()), uuid.New(), fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
			if err != nil || created.ID == uuid.Nil {
				t.Fatalf("Create() = %+v, %v; want server with initial diagnostics", created, err)
			}
			if created.LastTestStatus == nil || *created.LastTestStatus != test.status || created.LastTestCode == nil || *created.LastTestCode != test.code || created.LastTestedAt == nil {
				t.Fatalf("created diagnostics = %+v; want %s/%s with observation time", created, test.status, test.code)
			}
			record := store.records[created.ID]
			if record.LastTestStatus == nil || *record.LastTestStatus != test.status || record.LastTestCode == nil || *record.LastTestCode != test.code || record.LastTestedAt == nil || !record.LastTestedAt.Equal(*created.LastTestedAt) {
				t.Fatalf("stored diagnostics do not match the creation response: %+v", record)
			}
			if test.err == nil {
				if record.DiscoveredVersion == nil || *record.DiscoveredVersion != "5.0.0" || created.DiscoveredVersion == nil || *created.DiscoveredVersion != *record.DiscoveredVersion {
					t.Fatal("successful probe metadata was not persisted and returned")
				}
			} else if record.DiscoveredVersion != nil || created.DiscoveredVersion != nil {
				t.Fatal("failed probe exposed unverified version metadata")
			}
		})
	}
}

func TestCreateRejectsInvalidServerBeforePersistence(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	_, err := service.Create(context.Background(), authz.User(uuid.New()), uuid.New(), fixtureCreate("primary", "https://user:credential@dns.example.test", "localhost", "api-key-value"))
	if !errors.Is(err, ErrServerInput) {
		t.Fatalf("Create() error = %v, want ErrServerInput", err)
	}
	if store.created != 0 {
		t.Fatalf("store create calls = %d, want 0", store.created)
	}
}

func TestListAndGetAuthorizeBeforeReturningServer(t *testing.T) {
	environmentID := uuid.New()
	serverID := uuid.New()
	now := time.Now().UTC()
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{
		serverID: {ID: serverID, EnvironmentID: environmentID, Name: "primary", ProviderID: "fixture-rrsets", TargetKey: "fixture", Settings: map[string]string{"base_url": "https://dns.example.test", "server_id": "localhost"}, EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte("nonce"), Ciphertext: []byte("cipher")}}, CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now},
	}}
	relationships := &serverTestRelationships{roles: map[authz.Resource]authz.Relation{authz.Environment(environmentID): authz.RelationViewer}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, relationships)
	page, err := service.List(context.Background(), authz.User(uuid.New()), environmentID, 0, 0)
	if err != nil || len(page.Items) != 1 || !page.Items[0].CredentialConfigured {
		t.Fatalf("List() = %+v, %v", page, err)
	}
	if page.Items[0].Role != authz.RelationViewer {
		t.Fatalf("list role = %q; want viewer", page.Items[0].Role)
	}
	value, err := service.Get(context.Background(), authz.User(uuid.New()), environmentID, serverID)
	if err != nil || value.ID != serverID || value.Role != authz.RelationViewer {
		t.Fatalf("Get() = %+v, %v", value, err)
	}
	_, err = service.Get(context.Background(), authz.User(uuid.New()), uuid.New(), serverID)
	if !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("cross-environment Get() error = %v, want hidden", err)
	}
}

func TestUpdateMetadataPreservesCredentialAndReplacementChangesIt(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "old-secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	original := store.records[created.ID]
	credential := original.EncryptedSecrets["api_key"]
	credential.Ciphertext = []byte("unreadable-envelope")
	original.EncryptedSecrets["api_key"] = credential
	store.records[created.ID] = original
	name := "renamed"
	updated, err := service.Update(context.Background(), authz.User(uuid.New()), environmentID, created.ID, UpdateInput{Name: &name})
	if err != nil {
		t.Fatalf("Update(metadata) error = %v", err)
	}
	if updated.Name != name || string(store.records[created.ID].EncryptedSecrets["api_key"].Ciphertext) != string(original.EncryptedSecrets["api_key"].Ciphertext) || string(store.records[created.ID].EncryptedSecrets["api_key"].Nonce) != string(original.EncryptedSecrets["api_key"].Nonce) {
		t.Fatal("metadata update changed the stored credential")
	}
	if store.metadata != 1 || store.updated != 0 {
		t.Fatalf("metadata updates = %d, full updates = %d", store.metadata, store.updated)
	}
	newSecret := "new-secret"
	if _, err := service.Update(context.Background(), authz.User(uuid.New()), environmentID, created.ID, fixtureSecretPatch(newSecret)); err != nil {
		t.Fatalf("Update(credential) error = %v", err)
	}
	replaced := store.records[created.ID]
	key, _ := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if plaintext, err := key.Decrypt(secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: replaced.EncryptedSecrets["api_key"].Nonce, Ciphertext: replaced.EncryptedSecrets["api_key"].Ciphertext}, secrets.ConnectionFieldAAD(created.ID.String(), "fixture-rrsets", "api_key")); err != nil || string(plaintext) != newSecret {
		t.Fatalf("new credential did not decrypt: %v", err)
	}
	if string(replaced.EncryptedSecrets["api_key"].Ciphertext) == string(original.EncryptedSecrets["api_key"].Ciphertext) {
		t.Fatal("old credential ciphertext remained after replacement")
	}
}

func TestUpdateCanReplaceCredentialWithoutDecryptingOldEnvelope(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "old-secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	corrupted := store.records[created.ID]
	credential := corrupted.EncryptedSecrets["api_key"]
	credential.Ciphertext = []byte("corrupted-envelope")
	corrupted.EncryptedSecrets["api_key"] = credential
	store.records[created.ID] = corrupted
	replacement := "new-secret"
	if _, err := service.Update(context.Background(), authz.User(uuid.New()), environmentID, created.ID, fixtureSecretPatch(replacement)); err != nil {
		t.Fatalf("Update(api_key) error = %v", err)
	}
	key, _ := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	replaced := store.records[created.ID]
	plaintext, err := key.Decrypt(secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: replaced.EncryptedSecrets["api_key"].Nonce, Ciphertext: replaced.EncryptedSecrets["api_key"].Ciphertext}, secrets.ConnectionFieldAAD(created.ID.String(), "fixture-rrsets", "api_key"))
	if err != nil || string(plaintext) != replacement {
		t.Fatalf("replacement credential decrypt = %q, %v", plaintext, err)
	}
}

func TestUpdateConnectionMaterialClearsDiagnostics(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil || created.LastTestStatus == nil {
		t.Fatalf("Create() = %+v, %v; want initial diagnostics", created, err)
	}
	existing := store.records[created.ID]
	existing.Settings["ca_bundle_pem"] = "configured private CA"
	store.records[created.ID] = existing
	updated, err := service.Update(t.Context(), authz.User(uuid.New()), environmentID, created.ID, fixtureSettingPatch("ca_bundle_pem", ""))
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if updated.LastTestStatus != nil || updated.DiscoveredVersion != nil || store.updated != 1 {
		t.Fatalf("updated diagnostics = status %v, version %v; metadata updates = %d, want cleared once", updated.LastTestStatus, updated.DiscoveredVersion, store.updated)
	}
}

func TestUpdateUnchangedConnectionMetadataPreservesDiagnostics(t *testing.T) {
	for _, kind := range []string{"rename", "empty CA"} {
		t.Run(kind, func(t *testing.T) {
			store := &serverTestStore{}
			service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
			actor, environmentID := authz.User(uuid.New()), uuid.New()
			created, err := service.Create(t.Context(), actor, environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
			if err != nil {
				t.Fatal(err)
			}
			original := store.records[created.ID]
			input := UpdateInput{Name: stringPointer("renamed")}
			if kind == "empty CA" {
				input = fixtureSettingPatch("ca_bundle_pem", "")
			}
			updated, err := service.Update(t.Context(), actor, environmentID, created.ID, input)
			if err != nil {
				t.Fatal(err)
			}
			current := store.records[created.ID]
			if updated.LastTestStatus == nil || updated.DiscoveredVersion == nil || updated.LastTestedAt == nil ||
				*updated.LastTestStatus != *created.LastTestStatus || *updated.DiscoveredVersion != *created.DiscoveredVersion ||
				!updated.LastTestedAt.Equal(*created.LastTestedAt) || !current.ConfigurationUpdatedAt.Equal(original.ConfigurationUpdatedAt) {
				t.Fatal("unchanged connection metadata discarded its diagnostics or configuration revision")
			}
			if input.Name != nil && updated.Name != *input.Name {
				t.Fatal("metadata rename was not applied")
			}
		})
	}
}

func TestUpdateRejectsStaleConfigurationSnapshot(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	const concurrentName = "concurrent-name"
	store.updateHook = func(record db.ServerRecord) {
		current := store.records[record.ID]
		current.Name = concurrentName
		current.UpdatedAt = current.UpdatedAt.Add(time.Second)
		current.ConfigurationUpdatedAt = current.ConfigurationUpdatedAt.Add(time.Second)
		store.records[record.ID] = current
	}
	replacement := "replacement-secret"
	if _, err := service.Update(context.Background(), authz.User(uuid.New()), environmentID, created.ID, fixtureSecretPatch(replacement)); !errors.Is(err, ErrServerChanged) {
		t.Fatalf("Update() error = %v, want ErrServerChanged", err)
	}
	if got := store.records[created.ID].Name; got != concurrentName {
		t.Fatalf("name after rejected stale update = %q, want %q", got, concurrentName)
	}
}

func TestUpdatePreservesConcurrentNameDuringConnectionChange(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	existing := store.records[created.ID]
	existing.Settings["ca_bundle_pem"] = "configured private CA"
	const concurrentName = "concurrent-name"
	store.updateHook = func(record db.ServerRecord) {
		current := store.records[record.ID]
		current.Name = concurrentName
		current.UpdatedAt = current.UpdatedAt.Add(time.Second)
		store.records[record.ID] = current
	}
	updated, err := service.Update(t.Context(), authz.User(uuid.New()), environmentID, created.ID, fixtureSettingPatch("ca_bundle_pem", ""))
	if err != nil {
		t.Fatalf("Update() error = %v, want last-commit metadata update", err)
	}
	if updated.Name != concurrentName || updated.Settings["server_id"] != created.Settings["server_id"] {
		t.Fatalf("updated server = %+v, want concurrent name and original server identifier", updated)
	}
	if got := store.records[created.ID].Name; got != concurrentName {
		t.Fatalf("name after connection update = %q, want %q", got, concurrentName)
	}
}

func TestPersistTestResultRejectsStaleConfiguration(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	snapshot := store.records[created.ID]
	key := "example-replacement-key"
	if _, err := service.Update(context.Background(), authz.User(uuid.New()), environmentID, created.ID, fixtureSecretPatch(key)); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	result, err := service.persistTestResultAt(context.Background(), snapshot, TestResult{Status: "passed", Code: stringPointer("ok"), Version: stringPointer("5.0.0")}, true)
	if err != nil || result.Code == nil || *result.Code != "configuration_changed" {
		t.Fatalf("persistTestResultAt() = %+v, %v; want configuration_changed", result, err)
	}
	if got := store.records[created.ID].Settings["base_url"]; got != created.Settings["base_url"] {
		t.Fatalf("server base URL = %q, want %q", got, created.Settings["base_url"])
	}
}

func TestPersistTestResultAllowsConcurrentDiagnostics(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	snapshot := store.records[created.ID]
	if _, err := service.persistTestResultAt(context.Background(), snapshot, TestResult{Status: "passed", Code: stringPointer("ok")}, true); err != nil {
		t.Fatalf("first persistTestResultAt() error = %v", err)
	}
	if result, err := service.persistTestResultAt(context.Background(), snapshot, TestResult{Status: "passed", Code: stringPointer("ok")}, true); err != nil || result.Code == nil || *result.Code != "ok" {
		t.Fatalf("second persistTestResultAt() = %+v, %v; want success", result, err)
	}
}

func TestTestPersistsPassedAndFailedDiagnostics(t *testing.T) {
	store := &serverTestStore{}
	probe := &serverTestClient{profile: connector.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{}, testProviderForClient(probe))
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	result, err := service.Test(context.Background(), authz.User(uuid.New()), environmentID, created.ID, nil)
	if err != nil || result.Status != "passed" || probe.calls != 2 || store.diagnostics != 1 {
		t.Fatalf("Test(passed) = %+v, %v; calls=%d diagnostics=%d", result, err, probe.calls, store.diagnostics)
	}
	probe.err = connector.ErrAuthentication
	result, err = service.Test(context.Background(), authz.User(uuid.New()), environmentID, created.ID, nil)
	if err != nil || result.Status != "failed" || result.Code == nil || *result.Code != "authentication_failed" || result.Detail == nil || *result.Detail != "DNS connection test failed" {
		t.Fatalf("Test(failed) = %+v, %v", result, err)
	}
}

func TestDeleteRemovesOnlyLocalServer(t *testing.T) {
	store := &serverTestStore{}
	relationships := &serverTestRelationships{}
	probe := &serverTestClient{profile: connector.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, relationships, testProviderForClient(probe))
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.New()), environmentID, fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	probeCalls := probe.calls
	if err := service.Delete(context.Background(), authz.User(uuid.New()), environmentID, created.ID); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if len(store.records) != 0 {
		t.Fatalf("records = %d after detach, want 0", len(store.records))
	}
	if probe.calls != probeCalls {
		t.Fatalf("detach invoked provider probe %d additional times", probe.calls-probeCalls)
	}
	if err := service.Delete(t.Context(), authz.User(uuid.New()), environmentID, created.ID); err != nil || store.deleted != 1 {
		t.Fatalf("authorized cleanup of absent server = %v, deletes = %d", err, store.deleted)
	}
}

func TestRemovalPermissionIncludesListenerOnlyServers(t *testing.T) {
	env, id := uuid.New(), uuid.New()
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{id: {ID: id, EnvironmentID: env}}}
	roles := &serverTestRelationships{roles: map[authz.Resource]authz.Relation{}}
	s := newServerTestService(t, store, serverTestAuthorizer{manageErr: authz.ErrForbidden}, roles)
	actor := authz.User(uuid.New())
	for _, test := range []struct {
		role           authz.Relation
		listener, want bool
	}{
		{authz.RelationAdmin, false, true},
		{authz.RelationOwner, true, true},
		{authz.RelationAdmin, true, false},
	} {
		roles.roles[authz.Environment(env)] = test.role
		if test.listener {
			store.listeners = []db.TransferListener{{EnvironmentID: env, ServerID: id}}
		}
		page, err := s.List(t.Context(), actor, env, 1, 0)
		if err != nil || len(page.Items) != 1 || page.Items[0].CanRemove != test.want {
			t.Fatalf("list permission for %+v: %v", test, err)
		}
		detail, err := s.Get(t.Context(), actor, env, id)
		if err != nil || detail.CanRemove != test.want {
			t.Fatalf("detail permission for %+v: %v", test, err)
		}
	}
	if err := s.Delete(t.Context(), actor, env, id); !errors.Is(err, authz.ErrForbidden) || store.deleted != 0 {
		t.Fatal("administrator removed a listener-only server")
	}
}

func TestDetachRetriesGrantCleanupAfterLocalDeletion(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	actor := authz.User(uuid.New())
	failure := errors.New("dependency unavailable")
	store := &serverTestStore{
		records:   map[uuid.UUID]db.ServerRecord{serverID: {ID: serverID, EnvironmentID: environmentID}},
		deleteErr: failure,
	}
	relationships := &serverTestRelationships{}
	attempts := 0
	relationships.remove = func(context.Context) error {
		if _, exists := store.records[serverID]; exists {
			t.Fatal("grant cleanup ran before server detachment")
		}
		attempts++
		if attempts == 1 {
			return failure
		}
		relationships.remove = nil
		return nil
	}
	service := newServerTestService(t, store, serverTestAuthorizer{}, relationships)
	if err := service.Delete(t.Context(), actor, environmentID, serverID); !errors.Is(err, failure) || attempts != 0 {
		t.Fatalf("failed detachment = %v, cleanup attempts = %d", err, attempts)
	}
	store.deleteErr = nil
	if err := service.Delete(t.Context(), actor, environmentID, serverID); !errors.Is(err, failure) || len(store.records) != 0 {
		t.Fatalf("interrupted cleanup = %v, live registrations = %d", err, len(store.records))
	}
	if err := service.Delete(t.Context(), actor, environmentID, serverID); err != nil || attempts != 2 {
		t.Fatalf("cleanup retry = %v, attempts = %d", err, attempts)
	}
	if err := service.Delete(t.Context(), actor, environmentID, serverID); err != nil {
		t.Fatalf("completed detachment retry = %v", err)
	}
}

func TestServerWritesAuthorizeWithinMutationLock(t *testing.T) {
	store := &serverTestStore{}
	authorizer := &serverTestAuthorizer{}
	probe := &serverTestClient{profile: connector.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}
	service := newServerTestService(t, store, authorizer, &serverTestRelationships{}, testProviderForClient(probe))
	locks := 0
	service.locker = serverTestLocker{before: func() {
		if probe.calls != min(locks, 1) {
			t.Fatalf("registration probe calls before lock %d = %d", locks+1, probe.calls)
		}
		locks++
		if locks > 1 {
			authorizer.manageErr = authz.ErrForbidden
			authorizer.hiddenErr = authz.ErrNotFound
		}
	}}
	environmentID, serverID := uuid.New(), uuid.New()
	actor := authz.User(uuid.New())
	input := fixtureCreate("primary", "https://dns.example.test", "localhost", "secret")
	if _, err := service.Create(t.Context(), actor, environmentID, input); !errors.Is(err, authz.ErrForbidden) || store.created != 0 || locks != 2 {
		t.Fatalf("registration after access changed = %v, writes = %d, locks = %d", err, store.created, locks)
	}
	store.records = map[uuid.UUID]db.ServerRecord{serverID: {ID: serverID, EnvironmentID: environmentID}}
	authorizer.hiddenErr = nil
	if _, err := service.Update(t.Context(), actor, environmentID, serverID, fixtureSecretPatch(input.Connection.Secrets["api_key"])); !errors.Is(err, authz.ErrNotFound) || store.updated != 0 {
		t.Fatalf("credential update after access changed = %v, writes = %d", err, store.updated)
	}
}

func TestDeleteHidesUnauthorizedServerExistence(t *testing.T) {
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{uuid.New(): {}}}
	service := newServerTestService(t, store, serverTestAuthorizer{hiddenErr: authz.ErrNotFound}, &serverTestRelationships{})
	err := service.Delete(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New())
	if !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("Delete() error = %v, want authz.ErrNotFound", err)
	}
	if store.deleted != 0 {
		t.Fatalf("store delete calls = %d, want 0", store.deleted)
	}
}

func (r *serverTestRelationships) ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	r.scopeReads++
	return nil, r.readErr
}

func (c *serverTestClient) ListZonesPage(context.Context, connector.PageInput) (connector.Page[connector.ZoneMetadata], error) {
	return connector.Page[connector.ZoneMetadata]{}, c.err
}
func (a serverTestAuthorizer) AuthorizeItemRead(context.Context, authz.Principal, uuid.UUID, authz.ResourceTarget) (authz.Relation, error) {
	if a.onZoneRead != nil {
		a.onZoneRead()
	}
	return authz.RelationViewer, errors.Join(a.activeErr, a.zoneReadErr)
}

type serverTestProvider struct {
	connect func(connector.ConnectionConfig) (connector.Client, error)
}

func (serverTestProvider) Describe() connector.Description {
	return connector.Description{ID: "fixture-rrsets", Name: "Fixture DNS", ConnectionFields: []connector.ConnectionField{
		{Key: "base_url", URL: true, Required: true},
		{Key: "server_id", Default: "localhost", Required: true},
		{Key: "api_key", Secret: true, Required: true, Editable: true},
		{Key: "ca_bundle_pem", WriteOnly: true, Editable: true, Multiline: true, ClearLabel: "Clear"},
	}}
}

func (serverTestProvider) PrepareSettings(_ context.Context, settings map[string]string) (connector.PreparedSettings, error) {
	endpoint, err := url.Parse(strings.TrimSpace(settings["base_url"]))
	if err != nil || endpoint.Host == "" || endpoint.User != nil {
		return connector.PreparedSettings{}, connector.ErrInvalidServerURL
	}
	canonical := maps.Clone(settings)
	canonical["base_url"] = strings.TrimRight(endpoint.String(), "/")
	canonical["server_id"] = strings.TrimSpace(canonical["server_id"])
	return connector.PreparedSettings{Settings: canonical, TargetKey: canonical["base_url"] + "\n" + canonical["server_id"]}, nil
}

func (p serverTestProvider) Connect(config connector.ConnectionConfig) (connector.Client, error) {
	return p.connect(config)
}

func testProvider(connect func(connector.ConnectionConfig) (connector.Client, error)) connector.Provider {
	return serverTestProvider{connect: connect}
}

func registryWithTestProvider(t *testing.T, providers ...connector.Provider) *Registry {
	t.Helper()
	registry, err := NewRegistry(providers...)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func fixtureCreate(name, endpoint, upstreamID, secret string) CreateInput {
	return CreateInput{Name: name, Connection: ProviderConfiguration{
		Provider: "fixture-rrsets", Settings: map[string]string{"base_url": endpoint, "server_id": upstreamID},
		Secrets: map[string]string{"api_key": secret},
	}}
}

func fixtureSettingPatch(field, value string) UpdateInput {
	return UpdateInput{Connection: &ProviderConfiguration{Provider: "fixture-rrsets", Settings: map[string]string{field: value}}}
}

func fixtureSecretPatch(value string) UpdateInput {
	return UpdateInput{Connection: &ProviderConfiguration{Provider: "fixture-rrsets", Secrets: map[string]string{"api_key": value}}}
}
