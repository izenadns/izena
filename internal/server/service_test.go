package server

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/pdns"
	"github.com/izenadns/izena/internal/secrets"
)

type serverTestStore struct {
	records        map[uuid.UUID]db.PDNSServerRecord
	created        int
	deleted        int
	updated        int
	metadata       int
	diagnostics    int
	createErr      error
	deleteErr      error
	updateErr      error
	updateHook     func(db.PDNSServerRecord)
	diagnosticsErr error
	byIDErr        error
	listCalls      int
}

func (s *serverTestStore) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	return db.EnvironmentRecord{ID: id}, nil
}

func (s *serverTestStore) CreatePDNSServer(_ context.Context, record db.PDNSServerRecord) (db.PDNSServerRecord, error) {
	s.created++
	if s.createErr != nil {
		return db.PDNSServerRecord{}, s.createErr
	}
	if s.records == nil {
		s.records = make(map[uuid.UUID]db.PDNSServerRecord)
	}
	if _, ok := s.records[record.ID]; ok {
		return db.PDNSServerRecord{}, db.ErrPDNSServerConflict
	}
	s.records[record.ID] = record
	return record, nil
}

func (s *serverTestStore) PDNSServerByID(_ context.Context, id uuid.UUID) (db.PDNSServerRecord, error) {
	if s.byIDErr != nil {
		return db.PDNSServerRecord{}, s.byIDErr
	}
	record, ok := s.records[id]
	if !ok {
		return db.PDNSServerRecord{}, db.ErrPDNSServerNotFound
	}
	return record, nil
}

func (s *serverTestStore) PDNSServerRegistrations(_ context.Context, environmentID, id uuid.UUID) ([]db.PDNSServerRegistration, error) {
	record, ok := s.records[id]
	if !ok || record.EnvironmentID != environmentID {
		return nil, nil
	}
	var registrations []db.PDNSServerRegistration
	for _, alias := range s.records {
		if alias.BaseURL == record.BaseURL && alias.ServerID == record.ServerID {
			registrations = append(registrations, db.PDNSServerRegistration{ID: alias.ID, EnvironmentID: alias.EnvironmentID})
		}
	}
	return registrations, nil
}

func (s *serverTestStore) ListPDNSServersByEnvironment(_ context.Context, environmentID uuid.UUID, allowedIDs []uuid.UUID, limit, offset int) ([]db.PDNSServerRecord, int64, error) {
	s.listCalls++
	result := make([]db.PDNSServerRecord, 0)
	for _, record := range s.records {
		if record.EnvironmentID == environmentID && (allowedIDs == nil || slices.Contains(allowedIDs, record.ID)) {
			result = append(result, record)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID.String() < result[j].ID.String() })
	if offset >= len(result) {
		return []db.PDNSServerRecord{}, int64(len(result)), nil
	}
	end := offset + limit
	if end > len(result) {
		end = len(result)
	}
	return result[offset:end], int64(len(result)), nil
}

func (s *serverTestStore) DeletePDNSServer(_ context.Context, environmentID, id uuid.UUID) error {
	s.deleted++
	if s.deleteErr != nil {
		return s.deleteErr
	}
	record, ok := s.records[id]
	if !ok || record.EnvironmentID != environmentID {
		return db.ErrPDNSServerNotFound
	}
	delete(s.records, id)
	return nil
}

func (s *serverTestStore) UpdatePDNSServer(_ context.Context, record db.PDNSServerRecord, expectedUpdatedAt, expectedConfigurationUpdatedAt time.Time) (db.PDNSServerRecord, error) {
	s.updated++
	if s.updateErr != nil {
		return db.PDNSServerRecord{}, s.updateErr
	}
	if s.updateHook != nil {
		s.updateHook(record)
	}
	current, ok := s.records[record.ID]
	if !ok {
		return db.PDNSServerRecord{}, db.ErrPDNSServerNotFound
	}
	if !current.UpdatedAt.Equal(expectedUpdatedAt) || !current.ConfigurationUpdatedAt.Equal(expectedConfigurationUpdatedAt) {
		return db.PDNSServerRecord{}, db.ErrPDNSServerChanged
	}
	record.DiscoveredDaemonType = nil
	record.DiscoveredVersion = nil
	record.LastTestStatus = nil
	record.LastTestCode = nil
	record.LastTestedAt = nil
	s.records[record.ID] = record
	return record, nil
}

func (s *serverTestStore) UpdatePDNSServerMetadata(_ context.Context, record db.PDNSServerRecord, changes db.PDNSServerMetadataChanges) (db.PDNSServerRecord, error) {
	s.metadata++
	if s.updateErr != nil {
		return db.PDNSServerRecord{}, s.updateErr
	}
	if s.updateHook != nil {
		s.updateHook(record)
	}
	current, ok := s.records[record.ID]
	if !ok {
		return db.PDNSServerRecord{}, db.ErrPDNSServerNotFound
	}
	connectionChanged := changes.CABundleSet && !reflect.DeepEqual(current.CABundlePEM, record.CABundlePEM)
	if changes.NameSet {
		current.Name = record.Name
	}
	if changes.CABundleSet {
		current.CABundlePEM = record.CABundlePEM
	}
	current.UpdatedAt = record.UpdatedAt
	if connectionChanged {
		current.ConfigurationUpdatedAt = record.UpdatedAt
		current.DiscoveredDaemonType = nil
		current.DiscoveredVersion = nil
		current.LastTestStatus = nil
		current.LastTestCode = nil
		current.LastTestedAt = nil
	}
	s.records[record.ID] = current
	return current, nil
}

func (s *serverTestStore) UpdatePDNSServerDiagnostics(_ context.Context, record db.PDNSServerRecord, expected db.PDNSServerDiagnosticsRevision) (db.PDNSServerRecord, error) {
	s.diagnostics++
	if s.diagnosticsErr != nil {
		return db.PDNSServerRecord{}, s.diagnosticsErr
	}
	current, ok := s.records[record.ID]
	if !ok {
		return db.PDNSServerRecord{}, db.ErrPDNSServerChanged
	}
	if !current.ConfigurationUpdatedAt.Equal(expected.ConfigurationUpdatedAt) {
		return db.PDNSServerRecord{}, db.ErrPDNSServerChanged
	}
	if expected.MatchLastTestedAt && ((current.LastTestedAt == nil) != (expected.LastTestedAt == nil) || current.LastTestedAt != nil && !current.LastTestedAt.Equal(*expected.LastTestedAt)) {
		return db.PDNSServerRecord{}, db.ErrPDNSServerChanged
	}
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
	calls       *[]serverAuthorizationCall
}

func (a serverTestAuthorizer) Admit(ctx context.Context, _ authz.Principal) (context.Context, error) {
	return ctx, a.activeErr
}

func TestScopedZoneDiscoveryRejectsInactiveActors(t *testing.T) {
	actor := authz.ServiceAccount(uuid.NewString())
	environmentID, serverID := uuid.New(), uuid.New()
	relationships := &serverTestRelationships{roles: map[string]authz.Relation{environmentID.String(): authz.RelationOwner}}
	service := newServerTestService(t, &serverTestStore{}, serverTestAuthorizer{activeErr: authz.ErrForbidden}, relationships)
	if _, err := service.List(t.Context(), actor, environmentID, 100, 0); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("server discovery for disabled actor = %v, want forbidden", err)
	}
	if _, err := service.Get(t.Context(), actor, environmentID, serverID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("server ancestor read for disabled actor = %v, want forbidden", err)
	}
	if _, err := service.ListZones(t.Context(), actor, environmentID, serverID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("server-zone discovery for disabled actor = %v, want forbidden", err)
	}
	if _, err := service.GetZone(t.Context(), actor, environmentID, serverID, "selected.example."); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("zone role for disabled actor = %v, want forbidden", err)
	}
}

type serverAuthorizationCall struct {
	permission authz.Permission
	resource   authz.Resource
}

func (a serverTestAuthorizer) Authorize(_ context.Context, _ authz.Principal, permission authz.Permission, resource authz.Resource) error {
	if a.calls != nil {
		*a.calls = append(*a.calls, serverAuthorizationCall{permission: permission, resource: resource})
	}
	return a.manageErr
}

func (a serverTestAuthorizer) AuthorizeHidden(context.Context, authz.Principal, authz.Permission, authz.Resource) error {
	if a.hiddenErr != nil {
		return a.hiddenErr
	}
	return a.viewErr
}

type serverTestLocker struct{ before func() }

func (l serverTestLocker) Lock(ctx context.Context, run func(context.Context) error) error {
	if l.before != nil {
		l.before()
	}
	return run(ctx)
}

type serverTestRelationships struct {
	roles      map[string]authz.Relation
	readErr    error
	roleReads  int
	scopeReads int
	remove     func(context.Context) error
}

func (r *serverTestRelationships) DeleteServerZoneGrants(ctx context.Context, _, _ string) (bool, error) {
	if r.remove == nil {
		return false, nil
	}
	return true, r.remove(ctx)
}

func (r *serverTestRelationships) EnvironmentRoles(_ context.Context, _ authz.Principal, ids []string) (map[string]authz.Relation, error) {
	r.roleReads++
	result := make(map[string]authz.Relation)
	for _, id := range ids {
		if role := r.roles[id]; role != "" {
			result[id] = role
		}
	}
	return result, r.readErr
}

type serverTestScopedRelationships struct {
	serverTestRelationships
	grants []authz.ScopedRole
}

func (r *serverTestScopedRelationships) ListPrincipalScopedGrants(context.Context, authz.Principal, string) ([]authz.ScopedRole, error) {
	r.scopeReads++
	return append([]authz.ScopedRole(nil), r.grants...), nil
}

func TestEnvironmentOwnerReadsIgnoreScopedDiscoveryFailure(t *testing.T) {
	environmentID := uuid.New()
	actor := authz.User(uuid.NewString())
	relationships := &serverTestFailingScopedRelationships{
		serverTestRelationships: serverTestRelationships{roles: map[string]authz.Relation{environmentID.String(): authz.RelationOwner}},
	}
	client := &serverTestZoneClient{zones: []pdns.Zone{{ID: "selected.example."}, {ID: "sibling.example."}}}
	service := newServerTestService(t, &serverTestStore{}, serverTestAuthorizer{}, relationships, serverTestClientFactory{client: client})
	created, err := service.Create(t.Context(), actor, environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "test-key",
	})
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
	zones, err := service.ListZones(t.Context(), actor, environmentID, created.ID)
	if err != nil || len(zones) != len(client.zones) {
		t.Errorf("ListZones() = %+v, %v; want all owned zones", zones, err)
	}
	for _, zone := range zones {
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
	store := &serverTestStore{records: make(map[uuid.UUID]db.PDNSServerRecord)}
	ids := make([]uuid.UUID, 1105)
	for index := range ids {
		id := uuid.MustParse(fmt.Sprintf("00000000-0000-0000-0000-%012d", index+1))
		ids[index] = id
		store.records[id] = db.PDNSServerRecord{ID: id, EnvironmentID: environmentID, Name: "server"}
	}
	relationships := &serverTestScopedRelationships{grants: []authz.ScopedRole{
		{EnvironmentID: environmentID.String(), ServerID: ids[1003].String(), ZoneID: "selected.example.", Relation: authz.RelationOperator},
		{EnvironmentID: environmentID.String(), ServerID: ids[1104].String(), Relation: authz.RelationViewer},
	}}
	service := newServerTestService(t, store, serverTestAuthorizer{hiddenErr: authz.ErrNotFound}, relationships)
	page, err := service.List(t.Context(), authz.User("reader"), environmentID, 1, 1)
	if err != nil || page.Total != 2 || len(page.Items) != 1 || page.Items[0].ID != ids[1104] {
		t.Fatalf("List(scoped, offset=1) = %+v, %v; want second authorized server and total 2", page, err)
	}
	if store.listCalls != 1 {
		t.Fatalf("server page reads = %d; want one filtered page", store.listCalls)
	}
	relationships.roles = map[string]authz.Relation{environmentID.String(): authz.RelationViewer}
	store.listCalls = 0
	page, err = service.List(t.Context(), authz.User("reader"), environmentID, 1, 1104)
	if err != nil || page.Total != 1105 || len(page.Items) != 1 || page.Items[0].ID != ids[1104] || store.listCalls != 1 {
		t.Fatalf("List(broad role) = %+v, %v, store reads=%d; want direct final page", page, err, store.listCalls)
	}
}

func TestServerHierarchyReadsPreserveScopeAndOperationBoundaries(t *testing.T) {
	environmentID, selectedID, siblingID := uuid.New(), uuid.New(), uuid.New()
	actors := []authz.Principal{authz.User("reader"), authz.ServiceAccount("reader"), {Kind: authz.PrincipalUser, ID: "reader", CredentialID: "credential"}}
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
		for _, actor := range actors {
			t.Run(test.name+"/"+string(actor.Kind)+"/"+actor.CredentialID, func(t *testing.T) {
				store := &serverTestStore{records: map[uuid.UUID]db.PDNSServerRecord{
					selectedID: {ID: selectedID, EnvironmentID: environmentID, Name: "Selected"},
					siblingID:  {ID: siblingID, EnvironmentID: environmentID, Name: "Sibling"},
				}}
				relationships := &serverTestScopedRelationships{serverTestRelationships: serverTestRelationships{roles: map[string]authz.Relation{environmentID.String(): test.environment}}}
				if test.server != "" {
					relationships.grants = append(relationships.grants, authz.ScopedRole{EnvironmentID: environmentID.String(), ServerID: selectedID.String(), Relation: test.server})
				}
				if test.zone != "" {
					relationships.grants = append(relationships.grants, authz.ScopedRole{EnvironmentID: environmentID.String(), ServerID: selectedID.String(), ZoneID: "selected.example.", Relation: test.zone})
				}
				// Operation admission deliberately denies all requests. Metadata
				// visibility must neither need nor replace that authorization.
				service := newServerTestService(t, store, serverTestAuthorizer{hiddenErr: authz.ErrNotFound}, relationships)
				page, err := service.List(t.Context(), actor, environmentID, 100, 0)
				if err != nil || page.Total != test.wantTotal || len(page.Items) != int(test.wantTotal) {
					t.Fatalf("List() = %+v, %v; want total %d", page, err, test.wantTotal)
				}
				value, err := service.Get(t.Context(), actor, environmentID, selectedID)
				if err != nil || value.ID != selectedID || value.Role != test.wantRole {
					t.Fatalf("Get(selected) = %+v, %v; want role %q", value, err, test.wantRole)
				}
				if test.wantTotal == 1 {
					if _, err := service.Get(t.Context(), actor, environmentID, siblingID); !errors.Is(err, authz.ErrNotFound) {
						t.Fatalf("Get(sibling) = %v; want hidden", err)
					}
				}
				if _, err := service.ClientForMutation(t.Context(), actor, environmentID, selectedID); !errors.Is(err, authz.ErrNotFound) {
					t.Fatalf("ClientForMutation() = %v; operation admission must remain authoritative", err)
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
}

type serverTestFailingScopedRelationships struct {
	serverTestRelationships
}

func (r *serverTestFailingScopedRelationships) ListPrincipalScopedGrants(context.Context, authz.Principal, string) ([]authz.ScopedRole, error) {
	r.scopeReads++
	return nil, authz.ErrAuthorizationStore
}

func TestServerHierarchyReadsFailClosedOnAuthorizationDependencyFailure(t *testing.T) {
	relationships := &serverTestRelationships{readErr: authz.ErrAuthorizationStore}
	service := newServerTestService(t, &serverTestStore{}, serverTestAuthorizer{zoneReadErr: authz.ErrAuthorizationStore}, relationships)
	environmentID, serverID := uuid.New(), uuid.New()
	if _, err := service.List(t.Context(), authz.User("reader"), environmentID, 100, 0); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("List() = %v; want dependency failure", err)
	}
	if _, err := service.Get(t.Context(), authz.User("reader"), environmentID, serverID); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("Get() = %v; want dependency failure", err)
	}
	if zones, err := service.ListZones(t.Context(), authz.User("reader"), environmentID, serverID); !errors.Is(err, authz.ErrAuthorizationStore) || zones != nil {
		t.Fatalf("ListZones() = %+v, %v; want dependency failure without data", zones, err)
	}
	if _, err := service.GetZone(t.Context(), authz.User("reader"), environmentID, serverID, "selected.example."); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("GetZone() = %v; want dependency failure", err)
	}
}

func newServerTestService(t *testing.T, store Store, auth authorizer, relationships serverRelationships, factories ...ClientFactory) *Service {
	t.Helper()
	key, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatalf("NewMasterKey() error = %v", err)
	}
	clientFactory := ClientFactory(serverTestClientFactory{client: &serverTestClient{profile: pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}})
	if len(factories) > 0 && factories[0] != nil {
		clientFactory = factories[0]
	}
	service, err := NewService(store, auth, relationships, serverTestLocker{}, key, clientFactory, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return service
}

type serverTestClient struct {
	profile pdns.Profile
	err     error
	calls   int
}

type serverTestZoneClient struct {
	serverTestClient
	zones     []pdns.Zone
	zoneReads int
}

func (c *serverTestZoneClient) ListZones(context.Context) ([]pdns.Zone, error) {
	c.zoneReads++
	if c.err != nil {
		return nil, c.err
	}
	return c.zones, nil
}

func (c *serverTestZoneClient) GetZone(context.Context, string) (pdns.Zone, error) {
	return pdns.Zone{}, nil
}

func (c *serverTestZoneClient) GetRRset(context.Context, string, string, string) (pdns.RRset, error) {
	return pdns.RRset{}, nil
}

func (c *serverTestClient) Probe(context.Context) (pdns.Profile, error) {
	c.calls++
	return c.profile, c.err
}

type serverTestClientFactory struct {
	client Client
}

func TestClientForMutationAuthorizesBeforeLoadingCredential(t *testing.T) {
	store := &serverTestStore{}
	relationships := &serverTestRelationships{}
	client := &serverTestZoneClient{serverTestClient: serverTestClient{profile: pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}}
	factory := serverTestClientFactory{client: client}
	service := newServerTestService(t, store, serverTestAuthorizer{hiddenErr: authz.ErrNotFound}, relationships, factory)
	_, err := service.ClientForMutation(context.Background(), authz.User("user"), uuid.New(), uuid.New())
	if !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("ClientForMutation() error = %v, want authorization failure", err)
	}
	if client.calls != 0 {
		t.Fatalf("probe calls = %d, want no client use", client.calls)
	}
}

func TestZoneTargetValidationReadsOnlyRequestedServers(t *testing.T) {
	store := &serverTestStore{records: make(map[uuid.UUID]db.PDNSServerRecord)}
	client := &serverTestZoneClient{
		serverTestClient: serverTestClient{profile: pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}},
		zones:            []pdns.Zone{{ID: "opaque/zone?one"}, {ID: "second.example."}},
	}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{}, serverTestClientFactory{client: client})
	environmentID := uuid.New()
	created, err := service.Create(t.Context(), authz.User(uuid.NewString()), environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(t.Context(), authz.User(uuid.NewString()), environmentID, CreateInput{
		Name: "unrelated", BaseURL: "https://unrelated.example.test", ServerID: "localhost", APIKey: "secret",
	}); err != nil {
		t.Fatal(err)
	}
	service.clients = ClientFactoryFunc(func(config pdns.Config) (Client, error) {
		if config.ConnectionID != created.ID.String() {
			t.Fatal("validation contacted an unrelated PowerDNS server")
		}
		return client, nil
	})
	targets := []authz.ZoneTarget{{ServerID: created.ID.String(), ZoneID: "opaque/zone?one"}, {ServerID: created.ID.String(), ZoneID: "second.example."}}
	exists, err := service.ZoneTargetsExist(t.Context(), environmentID, targets)
	if err != nil || !exists || client.zoneReads != 1 {
		t.Fatalf("requested zones = %t, %v, reads=%d", exists, err, client.zoneReads)
	}
	targets[0].ZoneID = "missing.example."
	if exists, err := service.ZoneTargetsExist(t.Context(), environmentID, targets); err != nil || exists {
		t.Fatalf("missing zone = %t, %v", exists, err)
	}
	if exists, err := service.ZoneTargetsExist(t.Context(), uuid.New(), targets); err != nil || exists {
		t.Fatalf("cross-environment server = %t, %v", exists, err)
	}
	failed := store.records[created.ID]
	status := "failed"
	failed.LastTestStatus = &status
	store.records[created.ID] = failed
	reads := client.zoneReads
	targets[0].ZoneID = "opaque/zone?one"
	if exists, err := service.ZoneTargetsExist(t.Context(), environmentID, targets); err != nil || !exists {
		t.Fatalf("recovered server with failed diagnostics = %t, %v", exists, err)
	}
	if client.zoneReads != reads+1 {
		t.Fatal("failed diagnostics prevented current zone verification")
	}
	client.err = &pdns.Error{Kind: pdns.ErrAuthentication}
	if exists, err := service.ZoneTargetsExist(t.Context(), environmentID, targets); !errors.Is(err, pdns.ErrAuthentication) || exists {
		t.Fatalf("live authentication failure = %t, %v", exists, err)
	}
}

func TestListZonesUsesOneScopeForVisibilityAndRoles(t *testing.T) {
	store := &serverTestStore{records: make(map[uuid.UUID]db.PDNSServerRecord)}
	environmentID := uuid.New()
	zoneID := "live.example."
	relationships := &serverTestScopedRelationships{grants: []authz.ScopedRole{{
		Relation:      authz.RelationAdmin,
		EnvironmentID: environmentID.String(),
		ZoneID:        zoneID,
	}}}
	client := &serverTestZoneClient{
		serverTestClient: serverTestClient{profile: pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}},
		zones: []pdns.Zone{
			{ID: zoneID, Name: zoneID, Kind: "native"},
			{ID: "hidden.example.", Name: "hidden.example.", Kind: "native"},
		},
	}
	service := newServerTestService(t, store, serverTestAuthorizer{}, relationships, serverTestClientFactory{client: client})
	created, err := service.Create(context.Background(), authz.User("user-1"), environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	relationships.grants[0].ServerID = created.ID.String()
	other, err := service.Create(context.Background(), authz.User("user-1"), environmentID, CreateInput{
		Name: "other", BaseURL: "https://other.example.test", ServerID: "localhost", APIKey: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if zones, err := service.ListZones(context.Background(), authz.User("user-1"), environmentID, other.ID); !errors.Is(err, authz.ErrNotFound) || len(zones) != 0 {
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
		{name: "environment owner", environment: authz.RelationOwner, wantRoles: []authz.Relation{authz.RelationOwner, authz.RelationOwner}},
	} {
		t.Run(test.name, func(t *testing.T) {
			relationships.roles = map[string]authz.Relation{environmentID.String(): test.environment}
			relationships.grants = relationships.grants[:1]
			if test.server != "" {
				relationships.grants = append(relationships.grants, authz.ScopedRole{EnvironmentID: environmentID.String(), ServerID: created.ID.String(), Relation: test.server})
			}
			relationships.roleReads, relationships.scopeReads, client.zoneReads = 0, 0, 0
			values, err := service.ListZones(t.Context(), authz.User("user-1"), environmentID, created.ID)
			if err != nil || len(values) != len(test.wantRoles) {
				t.Fatalf("ListZones() = %+v, %v; want %d authorized zones", values, err, len(test.wantRoles))
			}
			for index, role := range test.wantRoles {
				if values[index].ID != client.zones[index].ID || values[index].Role != role {
					t.Fatalf("zone %d = %+v; want %s at %s", index, values[index], client.zones[index].ID, role)
				}
			}
			wantScopeReads := 1
			if test.environment == authz.RelationOwner {
				wantScopeReads = 0
			}
			if relationships.roleReads != 1 || relationships.scopeReads != wantScopeReads || client.zoneReads != 1 {
				t.Fatalf("environment/scoped/live reads = %d/%d/%d; want 1/%d/1", relationships.roleReads, relationships.scopeReads, client.zoneReads, wantScopeReads)
			}
		})
	}
}

func TestZoneReadsVerifyServerParentBeforeLoadingCredentials(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	store := &serverTestStore{records: map[uuid.UUID]db.PDNSServerRecord{
		serverID: {ID: serverID, EnvironmentID: uuid.New()},
	}}
	for _, role := range []authz.Relation{authz.RelationViewer, authz.RelationOwner} {
		relationships := &serverTestRelationships{roles: map[string]authz.Relation{environmentID.String(): role}}
		service := newServerTestService(t, store, serverTestAuthorizer{}, relationships, ClientFactoryFunc(func(pdns.Config) (Client, error) {
			t.Fatal("constructed a PowerDNS client for a server in another environment")
			return nil, nil
		}))
		actor := authz.User("reader")
		zones, err := service.ListZones(t.Context(), actor, environmentID, serverID)
		if !errors.Is(err, ErrServerNotFound) || zones != nil {
			t.Fatalf("ListZones(%s) = %+v, %v; want server not found", role, zones, err)
		}
		if _, err := service.GetZone(t.Context(), actor, environmentID, serverID, "selected.example."); !errors.Is(err, ErrServerNotFound) {
			t.Fatalf("GetZone(%s) = %v; want server not found", role, err)
		}
		if _, err := service.GetDNSSEC(t.Context(), actor, environmentID, serverID, "selected.example."); !errors.Is(err, ErrServerNotFound) {
			t.Fatalf("GetDNSSEC(%s) = %v; want server not found", role, err)
		}
	}
}

func (f serverTestClientFactory) New(pdns.Config) (Client, error) {
	return f.client, nil
}

func TestCreateEncryptsCredentialAndReturnsSanitizedServer(t *testing.T) {
	store := &serverTestStore{}
	relationships := &serverTestRelationships{}
	var calls []serverAuthorizationCall
	service := newServerTestService(t, store, serverTestAuthorizer{calls: &calls}, relationships)
	environmentID := uuid.New()
	actor := authz.User(uuid.NewString())
	created, err := service.Create(context.Background(), actor, environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test/edge/", ServerID: "localhost", APIKey: "secret-api-key",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.APIKeyConfigured != true || created.BaseURL != "https://dns.example.test/edge" {
		t.Fatalf("created server = %+v", created)
	}
	if len(store.records) != 1 {
		t.Fatalf("records = %d, want 1", len(store.records))
	}
	wantCheck := serverAuthorizationCall{permission: authz.PermissionManageEnvironment, resource: authz.Environment(environmentID.String())}
	if !slices.Equal(calls, []serverAuthorizationCall{wantCheck, wantCheck}) {
		t.Fatalf("create authorization = %+v", calls)
	}
	for _, record := range store.records {
		if string(record.APIKeyCiphertext) == "secret-api-key" {
			t.Fatal("API key was stored in plaintext")
		}
		key, _ := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
		plaintext, err := key.Decrypt(secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: record.APIKeyNonce, Ciphertext: record.APIKeyCiphertext}, serverAAD(record.ID))
		if err != nil || string(plaintext) != "secret-api-key" {
			t.Fatalf("stored credential did not decrypt: %v", err)
		}
	}
}

func TestCreateReturnsPersistenceFailure(t *testing.T) {
	store := &serverTestStore{createErr: errors.New("database unavailable")}
	relationships := &serverTestRelationships{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, relationships)
	_, err := service.Create(context.Background(), authz.User(uuid.NewString()), uuid.New(), CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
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
		{name: "unreachable", err: pdns.ErrUnavailable, status: "failed", code: "unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &serverTestStore{
				diagnosticsErr: errors.New("diagnostics update unavailable"),
				byIDErr:        errors.New("database read unavailable"),
			}
			relationships := &serverTestRelationships{}
			probe := &serverTestClient{profile: pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}, err: test.err}
			service := newServerTestService(t, store, serverTestAuthorizer{}, relationships, serverTestClientFactory{client: probe})
			created, err := service.Create(t.Context(), authz.User(uuid.NewString()), uuid.New(), CreateInput{
				Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
			})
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
	_, err := service.Create(context.Background(), authz.User(uuid.NewString()), uuid.New(), CreateInput{
		Name: "primary", BaseURL: "https://user:credential@dns.example.test", ServerID: "localhost", APIKey: "api-key-value", // #nosec G101 -- intentionally tests rejecting URL userinfo
	})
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
	store := &serverTestStore{records: map[uuid.UUID]db.PDNSServerRecord{
		serverID: {ID: serverID, EnvironmentID: environmentID, Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKeyNonce: []byte("nonce"), APIKeyCiphertext: []byte("cipher"), CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now},
	}}
	relationships := &serverTestRelationships{roles: map[string]authz.Relation{environmentID.String(): authz.RelationViewer}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, relationships)
	page, err := service.List(context.Background(), authz.User(uuid.NewString()), environmentID, 0, 0)
	if err != nil || len(page.Items) != 1 || !page.Items[0].APIKeyConfigured {
		t.Fatalf("List() = %+v, %v", page, err)
	}
	if page.Items[0].Role != authz.RelationViewer {
		t.Fatalf("list role = %q; want viewer", page.Items[0].Role)
	}
	value, err := service.Get(context.Background(), authz.User(uuid.NewString()), environmentID, serverID)
	if err != nil || value.ID != serverID || value.Role != authz.RelationViewer {
		t.Fatalf("Get() = %+v, %v", value, err)
	}
	_, err = service.Get(context.Background(), authz.User(uuid.NewString()), uuid.New(), serverID)
	if !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("cross-environment Get() error = %v, want hidden", err)
	}
}

func TestUpdateMetadataPreservesCredentialAndReplacementChangesIt(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.NewString()), environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "old-secret",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	original := store.records[created.ID]
	original.APIKeyCiphertext = []byte("unreadable-envelope")
	store.records[created.ID] = original
	name := "renamed"
	updated, err := service.Update(context.Background(), authz.User(uuid.NewString()), environmentID, created.ID, UpdateInput{Name: &name})
	if err != nil {
		t.Fatalf("Update(metadata) error = %v", err)
	}
	if updated.Name != name || string(store.records[created.ID].APIKeyCiphertext) != string(original.APIKeyCiphertext) || string(store.records[created.ID].APIKeyNonce) != string(original.APIKeyNonce) {
		t.Fatal("metadata update changed the stored credential")
	}
	if store.metadata != 1 || store.updated != 0 {
		t.Fatalf("metadata updates = %d, full updates = %d", store.metadata, store.updated)
	}
	newSecret := "new-secret"
	if _, err := service.Update(context.Background(), authz.User(uuid.NewString()), environmentID, created.ID, UpdateInput{APIKey: &newSecret}); err != nil {
		t.Fatalf("Update(credential) error = %v", err)
	}
	replaced := store.records[created.ID]
	key, _ := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if plaintext, err := key.Decrypt(secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: replaced.APIKeyNonce, Ciphertext: replaced.APIKeyCiphertext}, serverAAD(created.ID)); err != nil || string(plaintext) != newSecret {
		t.Fatalf("new credential did not decrypt: %v", err)
	}
	if string(replaced.APIKeyCiphertext) == string(original.APIKeyCiphertext) {
		t.Fatal("old credential ciphertext remained after replacement")
	}
}

func TestUpdateCanReplaceCredentialWithoutDecryptingOldEnvelope(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.NewString()), environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "old-secret",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	corrupted := store.records[created.ID]
	corrupted.APIKeyCiphertext = []byte("corrupted-envelope")
	store.records[created.ID] = corrupted
	replacement := "new-secret"
	if _, err := service.Update(context.Background(), authz.User(uuid.NewString()), environmentID, created.ID, UpdateInput{APIKey: &replacement}); err != nil {
		t.Fatalf("Update(api_key) error = %v", err)
	}
	key, _ := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	replaced := store.records[created.ID]
	plaintext, err := key.Decrypt(secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: replaced.APIKeyNonce, Ciphertext: replaced.APIKeyCiphertext}, serverAAD(created.ID))
	if err != nil || string(plaintext) != replacement {
		t.Fatalf("replacement credential decrypt = %q, %v", plaintext, err)
	}
}

func TestUpdateConnectionMaterialClearsDiagnostics(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.NewString()), environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
	if err != nil || created.LastTestStatus == nil {
		t.Fatalf("Create() = %+v, %v; want initial diagnostics", created, err)
	}
	existing := store.records[created.ID]
	existing.CABundlePEM = stringPointer("configured private CA")
	store.records[created.ID] = existing
	updated, err := service.Update(t.Context(), authz.User(uuid.NewString()), environmentID, created.ID, UpdateInput{CABundlePEM: stringPointer("")})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if updated.LastTestStatus != nil || updated.DiscoveredVersion != nil || store.metadata != 1 {
		t.Fatalf("updated diagnostics = status %v, version %v; metadata updates = %d, want cleared once", updated.LastTestStatus, updated.DiscoveredVersion, store.metadata)
	}
}

func TestUpdateUnchangedConnectionMetadataPreservesDiagnostics(t *testing.T) {
	for _, kind := range []string{"rename", "empty CA"} {
		t.Run(kind, func(t *testing.T) {
			store := &serverTestStore{}
			service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
			actor, environmentID := authz.User(uuid.NewString()), uuid.New()
			created, err := service.Create(t.Context(), actor, environmentID, CreateInput{
				Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
			})
			if err != nil {
				t.Fatal(err)
			}
			original := store.records[created.ID]
			input := UpdateInput{Name: stringPointer("renamed")}
			if kind == "empty CA" {
				input = UpdateInput{CABundlePEM: stringPointer("")}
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
	created, err := service.Create(context.Background(), authz.User(uuid.NewString()), environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	const concurrentName = "concurrent-name"
	store.updateHook = func(record db.PDNSServerRecord) {
		current := store.records[record.ID]
		current.Name = concurrentName
		current.UpdatedAt = current.UpdatedAt.Add(time.Second)
		current.ConfigurationUpdatedAt = current.ConfigurationUpdatedAt.Add(time.Second)
		store.records[record.ID] = current
	}
	replacement := "replacement-secret"
	if _, err := service.Update(context.Background(), authz.User(uuid.NewString()), environmentID, created.ID, UpdateInput{APIKey: &replacement}); !errors.Is(err, ErrServerChanged) {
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
	created, err := service.Create(context.Background(), authz.User(uuid.NewString()), environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	const concurrentName = "concurrent-name"
	store.updateHook = func(record db.PDNSServerRecord) {
		current := store.records[record.ID]
		current.Name = concurrentName
		current.UpdatedAt = current.UpdatedAt.Add(time.Second)
		store.records[record.ID] = current
	}
	updated, err := service.Update(t.Context(), authz.User(uuid.NewString()), environmentID, created.ID, UpdateInput{CABundlePEM: stringPointer("")})
	if err != nil {
		t.Fatalf("Update() error = %v, want last-commit metadata update", err)
	}
	if updated.Name != concurrentName || updated.ServerID != created.ServerID {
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
	created, err := service.Create(context.Background(), authz.User(uuid.NewString()), environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	snapshot := store.records[created.ID]
	key := "example-replacement-key"
	if _, err := service.Update(context.Background(), authz.User(uuid.NewString()), environmentID, created.ID, UpdateInput{APIKey: &key}); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	result, err := service.persistTestResultAt(context.Background(), snapshot, TestResult{Status: "passed", Code: stringPointer("ok"), Version: stringPointer("5.0.0")}, true)
	if err != nil || result.Code == nil || *result.Code != "configuration_changed" {
		t.Fatalf("persistTestResultAt() = %+v, %v; want configuration_changed", result, err)
	}
	if got := store.records[created.ID].BaseURL; got != created.BaseURL {
		t.Fatalf("server base URL = %q, want %q", got, created.BaseURL)
	}
}

func TestPersistTestResultAllowsConcurrentDiagnostics(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.NewString()), environmentID, CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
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
	probe := &serverTestClient{profile: pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{}, serverTestClientFactory{client: probe})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.NewString()), environmentID, CreateInput{Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	result, err := service.Test(context.Background(), authz.User(uuid.NewString()), environmentID, created.ID)
	if err != nil || result.Status != "passed" || probe.calls != 2 || store.diagnostics != 1 {
		t.Fatalf("Test(passed) = %+v, %v; calls=%d diagnostics=%d", result, err, probe.calls, store.diagnostics)
	}
	probe.err = pdns.ErrAuthentication
	result, err = service.Test(context.Background(), authz.User(uuid.NewString()), environmentID, created.ID)
	if err != nil || result.Status != "failed" || result.Code == nil || *result.Code != "authentication_failed" || result.Detail == nil || *result.Detail != "PowerDNS connection test failed" {
		t.Fatalf("Test(failed) = %+v, %v", result, err)
	}
}

func TestDeleteRemovesOnlyLocalServer(t *testing.T) {
	store := &serverTestStore{}
	relationships := &serverTestRelationships{}
	probe := &serverTestClient{profile: pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, relationships, serverTestClientFactory{client: probe})
	environmentID := uuid.New()
	created, err := service.Create(context.Background(), authz.User(uuid.NewString()), environmentID, CreateInput{Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret"})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	probeCalls := probe.calls
	if err := service.Delete(context.Background(), authz.User(uuid.NewString()), environmentID, created.ID); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if len(store.records) != 0 {
		t.Fatalf("records = %d after detach, want 0", len(store.records))
	}
	if probe.calls != probeCalls {
		t.Fatalf("detach invoked PowerDNS probe %d additional times", probe.calls-probeCalls)
	}
	if err := service.Delete(context.Background(), authz.User(uuid.NewString()), environmentID, created.ID); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("retry Delete() error = %v, want not found", err)
	}
}

func TestDetachRetriesGrantCleanupAfterLocalDeletion(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	actor := authz.User(uuid.NewString())
	failure := errors.New("dependency unavailable")
	store := &serverTestStore{
		records:   map[uuid.UUID]db.PDNSServerRecord{serverID: {ID: serverID, EnvironmentID: environmentID}},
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
	if err := service.Delete(t.Context(), actor, environmentID, serverID); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("completed detachment retry = %v, want not found", err)
	}
}

func TestServerWritesAuthorizeWithinMutationLock(t *testing.T) {
	store := &serverTestStore{}
	authorizer := &serverTestAuthorizer{}
	probe := &serverTestClient{profile: pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}
	service := newServerTestService(t, store, authorizer, &serverTestRelationships{}, serverTestClientFactory{client: probe})
	service.locker = serverTestLocker{before: func() {
		if probe.calls != 1 {
			t.Fatalf("registration probe calls before acquiring lock = %d", probe.calls)
		}
		authorizer.manageErr = authz.ErrForbidden
		authorizer.hiddenErr = authz.ErrNotFound
	}}
	environmentID, serverID := uuid.New(), uuid.New()
	actor := authz.User(uuid.NewString())
	input := CreateInput{Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret"}
	if _, err := service.Create(t.Context(), actor, environmentID, input); !errors.Is(err, authz.ErrForbidden) || store.created != 0 {
		t.Fatalf("registration after access changed = %v, writes = %d", err, store.created)
	}
	store.records = map[uuid.UUID]db.PDNSServerRecord{serverID: {ID: serverID, EnvironmentID: environmentID}}
	authorizer.hiddenErr = nil
	if _, err := service.Update(t.Context(), actor, environmentID, serverID, UpdateInput{APIKey: &input.APIKey}); !errors.Is(err, authz.ErrNotFound) || store.updated != 0 {
		t.Fatalf("credential update after access changed = %v, writes = %d", err, store.updated)
	}
}

func TestDeleteHidesUnauthorizedServerExistence(t *testing.T) {
	store := &serverTestStore{records: map[uuid.UUID]db.PDNSServerRecord{uuid.New(): {}}}
	service := newServerTestService(t, store, serverTestAuthorizer{hiddenErr: authz.ErrNotFound}, &serverTestRelationships{})
	err := service.Delete(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New())
	if !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("Delete() error = %v, want authz.ErrNotFound", err)
	}
	if store.deleted != 0 {
		t.Fatalf("store delete calls = %d, want 0", store.deleted)
	}
}

func (r *serverTestRelationships) ListPrincipalScopedGrants(context.Context, authz.Principal, string) ([]authz.ScopedRole, error) {
	r.scopeReads++
	return nil, r.readErr
}

func (a serverTestAuthorizer) AuthorizeZone(context.Context, authz.Principal, authz.Permission, string, authz.ZoneTarget) error {
	return a.hiddenErr
}
func (c *serverTestClient) ListZones(context.Context) ([]pdns.Zone, error)   { return nil, c.err }
func (*serverTestClient) GetZone(context.Context, string) (pdns.Zone, error) { return pdns.Zone{}, nil }
func (*serverTestClient) GetRRset(context.Context, string, string, string) (pdns.RRset, error) {
	return pdns.RRset{}, nil
}
func (*serverTestClient) GetDNSSEC(context.Context, string) (pdns.DNSSEC, error) {
	return pdns.DNSSEC{}, nil
}
func (*serverTestClient) GetZoneMetadata(context.Context, string) (pdns.ZoneMetadata, error) {
	return pdns.ZoneMetadata{}, nil
}
func (*serverTestClient) CreateZone(context.Context, pdns.ZoneCreateInput) (pdns.Zone, error) {
	return pdns.Zone{}, nil
}
func (*serverTestClient) UpdateZone(context.Context, string, pdns.ZoneUpdateInput) error { return nil }
func (*serverTestClient) DeleteZone(context.Context, string) error                       { return nil }
func (*serverTestClient) SetDNSSEC(context.Context, string, bool) error                  { return nil }
func (*serverTestClient) ReplaceRRset(context.Context, string, pdns.RRsetReplaceInput) error {
	return nil
}
func (*serverTestClient) DeleteRRset(context.Context, string, string, string) error { return nil }
func (*serverTestClient) RectifyZone(context.Context, string) error                 { return nil }
func (*serverTestClient) NotifyZone(context.Context, string) error                  { return nil }
func (*serverTestClient) AxfrZone(context.Context, string) error                    { return nil }

func (a serverTestAuthorizer) AuthorizeZoneRead(context.Context, authz.Principal, string, authz.ZoneTarget) (authz.Relation, error) {
	return authz.RelationViewer, errors.Join(a.activeErr, a.zoneReadErr)
}
