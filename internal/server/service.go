package server

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/providerlimit"
	"github.com/izenadns/izena/internal/secrets"
)

var (
	ErrCleanupPending   = errors.New("retired server grant cleanup pending")
	ErrServerNotFound   = db.ErrServerNotFound
	ErrServerConflict   = db.ErrServerConflict
	ErrServerInput      = errors.New("invalid DNS server input")
	ErrServerCredential = errors.New("DNS server credential is unavailable")
	ErrServerChanged    = db.ErrServerChanged
)

const (
	maxServerNameLength   = 200
	defaultServerPageSize = 50
	maxServerPageSize     = 100
)

type EndpointSummary struct {
	ID   uuid.UUID
	Name string
}

// Server is the sanitized server model returned to transport callers. It has
// no plaintext credential or encrypted envelope fields.
type Server struct {
	CanRemove            bool
	Endpoints            []EndpointSummary
	SharedStorage        bool
	Transfers            bool
	Degraded             bool
	ScopeRevision        string
	InventoryRevision    string
	Provider             string
	ProviderName         string
	ConfiguredFields     []string
	ID                   uuid.UUID
	EnvironmentID        uuid.UUID
	Name                 string
	Settings             map[string]string
	CredentialConfigured bool
	DiscoveredDaemonType *string
	DiscoveredVersion    *string
	LastTestStatus       *string
	LastTestCode         *string
	LastTestedAt         *time.Time
	CreatedAt            time.Time
	UpdatedAt            time.Time
	// Role covers every zone on this server. Exact-zone ancestor visibility
	// leaves it empty and does not grant server administration.
	Role authz.Relation
}

type ServerPage struct {
	Items  []Server
	Total  int64
	Limit  int
	Offset int
}

// Zone pairs provider state with the authority of the current caller.
type Zone struct {
	EditPending bool   `json:"-"`
	ZoneContext string `json:"-"`
	readRoute
	connector.Zone
	Role           authz.Relation `json:"-"`
	Records        []connector.IndividualRecord
	RecordCount    *int64
	RRsetCount     *int64
	ObservedCounts *ObservedZoneCounts `json:"-"`
}

type ObservedZoneCounts struct {
	ZoneCounts
	ObservedAt time.Time
}

func (c ObservedZoneCounts) ExpiresAt() time.Time {
	return c.ObservedAt.Add(db.ReportLifetime)
}

type ZoneObservations interface {
	ObserveZone(context.Context, db.ServerRecord, string, uuid.UUID, *Zone) error
	ObservePage(context.Context, db.ServerRecord, []Zone) error
}

type CreateInput struct {
	Name       string
	Connection ProviderConfiguration
}

type UpdateInput struct {
	Name       *string
	Connection *ProviderConfiguration
}

type TestResult struct {
	CatalogRevision *db.InventoryRevision
	TransportLost   bool
	StorageConflict bool
	Members         []MemberHealth
	Deferred        *providerlimit.Deferred
	Status          string
	Code            *string
	Detail          *string
	DaemonType      *string
	Version         *string
}

type serverRelationships interface {
	DeleteResourceGrants(context.Context, ...authz.Resource) (bool, error)
	ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error)
	ResourceRole(context.Context, authz.Principal, authz.Resource, ...authz.Relation) (authz.Relation, error)
}

type authorizer interface {
	Admit(context.Context, authz.Principal) (context.Context, error)
	Authorize(context.Context, authz.Principal, authz.Relation, authz.Resource) error
	AuthorizeHidden(context.Context, authz.Principal, authz.Relation, authz.Resource) error
	AuthorizeZoneRead(context.Context, authz.Principal, uuid.UUID, authz.ZoneTarget) (authz.Relation, error)
}

type accessLocker interface {
	locking.Locker
	WithDNSAccess(context.Context, authz.Principal, func(context.Context) error) error
}

type Service struct {
	rotation uint64

	workKey       secrets.MasterKey
	pending       chan struct{}
	slots         map[string]providerSlots
	store         Store
	locker        accessLocker
	authorizer    authorizer
	relationships serverRelationships
	masterKey     secrets.MasterKey
	registry      *Registry
	observations  ZoneObservations
}

func NewService(store Store, authorizer authorizer, relationships serverRelationships, locker accessLocker, masterKey, workKey secrets.MasterKey, registry *Registry, observations ZoneObservations) (*Service, error) {
	if store == nil || authorizer == nil || relationships == nil || locker == nil || registry == nil || observations == nil {
		return nil, ErrInvalidServer
	}
	slots := make(map[string]providerSlots, len(registry.ids))
	for _, id := range registry.ids {
		slots[id] = providerSlots{reads: make(chan struct{}, 6), writes: make(chan struct{}, MutationSlots(store.DNSWriteCapacity()))}
	}
	return &Service{
		store: store, authorizer: authorizer, relationships: relationships,
		workKey: workKey, observations: observations, slots: slots, pending: make(chan struct{}, 64),
		locker: locker, masterKey: masterKey, registry: registry,
	}, nil
}

func (s *Service) Create(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, input CreateInput) (Server, error) {
	if environmentID == uuid.Nil {
		return Server{}, ErrServerInput
	}
	name := strings.TrimSpace(input.Name)
	if !validConnectionName(name) {
		return Server{}, ErrServerInput
	}
	if err := s.locker.Lock(ctx, func(ctx context.Context) error {
		return s.authorizeEnvironmentManager(ctx, actor, authz.RelationAdmin, environmentID)
	}); err != nil {
		return Server{}, err
	}
	endpoint, err := s.newEndpoint(ctx, name, input.Connection)
	if err != nil {
		return Server{}, err
	}
	provider := input.Connection.Provider
	var result TestResult
	err = s.probe(ctx, actor, provider, func(ctx context.Context) error {
		return s.authorizeEnvironmentManager(ctx, actor, authz.RelationAdmin, environmentID)
	}, func() error {
		result = s.probeEndpoint(ctx, provider, endpoint, 0)
		if result.Deferred != nil {
			return result.Deferred
		}
		return nil
	})
	if err != nil {
		return Server{}, err
	}
	now := time.Now().UTC()
	record := recordWithTestResult(db.ServerRecord{
		ID: endpoint.ID, EnvironmentID: environmentID, Name: name, ProviderID: provider,
		TargetKey: endpoint.TargetKey, Settings: endpoint.Settings, EncryptedSecrets: endpoint.EncryptedSecrets,
	}, result, now)
	record.CreatedAt, record.UpdatedAt, record.ConfigurationUpdatedAt = now, now, now
	var created Server
	err = s.locker.Lock(ctx, func(ctx context.Context) error {
		if err := s.authorizeEnvironmentManager(ctx, actor, authz.RelationAdmin, environmentID); err != nil {
			return err
		}
		var err error
		created, err = s.insert(ctx, record)
		return err
	})
	return created, err
}

func (s *Service) newEndpoint(ctx context.Context, name string, connection ProviderConfiguration) (db.ServerEndpoint, error) {
	provider := s.registry.provider(connection.Provider)
	if provider == nil {
		return db.ServerEndpoint{}, ErrServerInput
	}
	config, err := validateProviderConfiguration(provider, connection, false)
	if err != nil {
		return db.ServerEndpoint{}, err
	}
	prepared, err := preparedSettings(ctx, provider, config.Settings)
	if err != nil {
		return db.ServerEndpoint{}, err
	}
	endpoint := db.ServerEndpoint{
		ID: uuid.New(), Name: name,
		TargetKey: prepared.TargetKey, Settings: prepared.Settings,
	}
	if err := s.encryptConnectionSecrets(config.Provider, &endpoint, config.Secrets); err != nil {
		return db.ServerEndpoint{}, err
	}
	return endpoint, nil
}

func (s *Service) authorizeEnvironmentManager(ctx context.Context, actor authz.Principal, role authz.Relation, environmentID uuid.UUID) error {
	if role != authz.RelationOwner && role != authz.RelationAdmin {
		return authz.ErrForbidden
	}
	if err := s.authorizer.Authorize(ctx, actor, role, authz.Environment(environmentID)); err != nil {
		return err
	}
	_, err := s.store.EnvironmentByID(ctx, environmentID)
	return err
}

func (s *Service) insert(ctx context.Context, record db.ServerRecord) (Server, error) {
	record, err := s.store.CreateServer(ctx, record)
	if err != nil {
		return Server{}, err
	}
	return s.serverFromRecord(record), nil
}

func (s *Service) List(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, limit, offset int) (ServerPage, error) {
	if environmentID == uuid.Nil {
		return ServerPage{}, ErrServerInput
	}
	if limit == 0 {
		limit = defaultServerPageSize
	}
	if limit < 1 || limit > maxServerPageSize || offset < 0 || offset > math.MaxInt32 {
		return ServerPage{}, ErrServerInput
	}
	scope, err := s.readScope(ctx, actor, authz.Environment(environmentID))
	if err != nil {
		return ServerPage{}, err
	}
	allowedIDs := slices.Collect(maps.Keys(scope.servers))
	if scope.role == "" && len(allowedIDs) == 0 {
		return ServerPage{}, authz.ErrNotFound
	}
	records, total, err := s.store.ListServersByEnvironment(ctx, environmentID, allowedIDs, limit, offset)
	// A nonempty collection proves a live parent through the server foreign key.
	if allowedIDs == nil && (total == 0 || err != nil) {
		_, parentErr := s.store.EnvironmentByID(ctx, environmentID)
		err = cmp.Or(parentErr, err)
	}
	if err != nil || allowedIDs != nil && total == 0 {
		return ServerPage{}, cmp.Or(err, authz.ErrNotFound)
	}
	items, err := s.describeServers(ctx, actor, scope, records)
	return ServerPage{Items: items, Total: total, Limit: limit, Offset: offset}, err
}

func (s *Service) Get(ctx context.Context, actor authz.Principal, environmentID, id uuid.UUID) (Server, error) {
	record, scope, err := s.readServer(ctx, actor, environmentID, id)
	if err != nil {
		return Server{}, err
	}
	items, err := s.describeServers(ctx, actor, scope, []db.ServerRecord{record})
	if err != nil {
		return Server{}, err
	}
	return items[0], nil
}

func (s *Service) Update(ctx context.Context, actor authz.Principal, environmentID, id uuid.UUID, input UpdateInput) (Server, error) {
	if environmentID == uuid.Nil || id == uuid.Nil || input.Name == nil && input.Connection == nil {
		return Server{}, ErrServerInput
	}
	var updated Server
	err := s.locker.Lock(ctx, func(ctx context.Context) error {
		var err error
		updated, err = s.updateLocked(ctx, actor, environmentID, id, input)
		return err
	})
	return updated, err
}

func (s *Service) updateLocked(ctx context.Context, actor authz.Principal, environmentID, id uuid.UUID, input UpdateInput) (Server, error) {
	record, err := s.authorizedRecord(ctx, actor, authz.RelationAdmin, environmentID, id)
	if err != nil {
		return Server{}, err
	}
	if len(record.Members) > 0 && input.Connection != nil {
		return Server{}, ErrServerConflict
	}
	expectedConfigurationUpdatedAt := record.ConfigurationUpdatedAt
	expectedUpdatedAt := record.UpdatedAt
	if input.Name != nil {
		record.Name = strings.TrimSpace(*input.Name)
	}
	if !validConnectionName(record.Name) {
		return Server{}, ErrServerInput
	}
	endpoint := record.Endpoint()
	configurationChanged, err := s.applyConnectionPatch(ctx, record.ProviderID, &endpoint, input.Connection)
	if err != nil {
		return Server{}, err
	}
	record.UpdatedAt = time.Now().UTC()
	var updated db.ServerRecord
	switch {
	case configurationChanged:
		record.Settings, record.EncryptedSecrets = endpoint.Settings, endpoint.EncryptedSecrets
		record.ConfigurationUpdatedAt = record.UpdatedAt
		updated, err = s.store.UpdateServer(ctx, record, expectedUpdatedAt, expectedConfigurationUpdatedAt, input.Name != nil)
	case input.Name != nil:
		updated, err = s.store.UpdateServerName(ctx, record)
	default:
		return s.serverFromRecord(record), nil
	}
	if err != nil {
		return Server{}, err
	}
	return s.serverFromRecord(updated), nil
}

func (s *Service) applyConnectionPatch(ctx context.Context, providerID string, endpoint *db.ServerEndpoint, input *ProviderConfiguration) (bool, error) {
	if input == nil {
		return false, nil
	}
	provider := s.registry.provider(providerID)
	if input.Provider != providerID || provider == nil || len(input.Settings)+len(input.Secrets) == 0 {
		return false, ErrServerInput
	}
	patch, err := validateProviderConfiguration(provider, *input, true)
	if err != nil {
		return false, err
	}
	settings := maps.Clone(endpoint.Settings)
	if settings == nil {
		settings = make(map[string]string)
	}
	for field, value := range patch.Settings {
		if value == "" {
			delete(settings, field)
		} else {
			settings[field] = value
		}
	}
	prepared, err := preparedSettings(ctx, provider, settings)
	if err != nil || prepared.TargetKey != endpoint.TargetKey {
		return false, ErrServerInput
	}
	changed := endpoint.InvalidBinding || !maps.Equal(endpoint.Settings, prepared.Settings) || len(patch.Secrets) != 0
	endpoint.Settings, endpoint.InvalidBinding = prepared.Settings, false
	if len(patch.Secrets) != 0 {
		if err := s.encryptConnectionSecrets(providerID, endpoint, patch.Secrets); err != nil {
			return false, err
		}
	}
	return changed, nil
}

// Testing one endpoint uses the same peer comparison as a registration
// check. Only an environment owner can request individual diagnostics.
func (s *Service) Test(ctx context.Context, actor authz.Principal, environmentID, id uuid.UUID, endpoint *uuid.UUID) (TestResult, error) {
	if environmentID == uuid.Nil || id == uuid.Nil || endpoint != nil && *endpoint == uuid.Nil {
		return TestResult{}, ErrServerInput
	}
	load := func(ctx context.Context) (db.ServerRecord, error) {
		if endpoint == nil {
			return s.authorizedRecord(ctx, actor, authz.RelationAdmin, environmentID, id)
		}
		if err := s.authorizeEnvironmentManager(ctx, actor, authz.RelationOwner, environmentID); err != nil {
			return db.ServerRecord{}, err
		}
		return s.serverRecord(ctx, environmentID, id)
	}
	var record db.ServerRecord
	if err := s.locker.WithDNSAccess(ctx, actor, func(ctx context.Context) error {
		var err error
		record, err = load(ctx)
		return err
	}); err != nil {
		return TestResult{}, err
	}
	index := -1
	if endpoint != nil {
		index = memberIndex(record, *endpoint)
		if index < 0 {
			return TestResult{}, ErrServerNotFound
		}
	}

	var result TestResult
	readErr := s.probe(ctx, actor, record.ProviderID, func(ctx context.Context) error {
		current, err := load(ctx)
		if err == nil && !current.ConfigurationUpdatedAt.Equal(record.ConfigurationUpdatedAt) {
			return ErrServerChanged
		}
		return err
	}, func() error {
		result = s.ProbeHealth(ctx, record, 0)
		if result.Deferred != nil && len(result.Members) == 0 {
			return result.Deferred
		}
		return nil
	})
	err := s.locker.Lock(ctx, func(ctx context.Context) error {
		current, err := load(authz.FreshRead(ctx))
		if err != nil {
			return err
		}
		if !current.ConfigurationUpdatedAt.Equal(record.ConfigurationUpdatedAt) {
			result = changedConfiguration(current)
			return nil
		}
		if readErr != nil {
			return readErr
		}
		if index >= 0 && !sameDiagnostics(current, record) {
			return ErrServerChanged
		}
		result, err = s.persistTestResultAt(ctx, record, result, true)
		return err
	})
	if err != nil {
		return TestResult{}, err
	}
	if index >= 0 {
		if index >= len(result.Members) || result.Members[index].ID != *endpoint {
			return TestResult{}, ErrServerChanged
		}
		m := result.Members[index]
		// A sibling's quota cannot undo the selected member's test.
		if m.Status == "passed" {
			result.Deferred = nil
		}
		result.Status, result.Code = m.Status, m.Code
		result.DaemonType, result.Version = nil, nil
	}
	if result.Deferred != nil {
		return TestResult{}, result.Deferred
	}
	return result, nil
}

func (s *Service) probeEndpoint(ctx context.Context, providerID string, endpoint db.ServerEndpoint, backgroundTimeout time.Duration) TestResult {
	client, err := s.connect(providerID, endpoint)
	if err != nil {
		return TestResult{Status: "failed", Code: stringPointer("invalid_server"), Detail: stringPointer("The server configuration is invalid")}
	}
	profile, probeErr := probeConnection(ctx, client, backgroundTimeout)
	result := TestResult{Status: "passed", Code: stringPointer("ok"), DaemonType: stringPointer(profile.DaemonType), Version: stringPointer(profile.Version)}
	if probeErr != nil {
		if errors.As(probeErr, &result.Deferred) {
			return TestResult{Deferred: result.Deferred}
		}
		result = failedProbeResult(probeErr)
	}
	return result
}

func probeConnection(ctx context.Context, client connector.Client, backgroundTimeout time.Duration) (connector.Profile, error) {
	if backgroundTimeout <= 0 {
		return client.Probe(ctx)
	}
	if queued, ok := client.(interface {
		ProbeBackground(context.Context, time.Duration) (connector.Profile, error)
	}); ok {
		return queued.ProbeBackground(ctx, backgroundTimeout)
	}
	ctx, cancel := context.WithTimeout(ctx, backgroundTimeout)
	defer cancel()
	return client.Probe(ctx)
}

// Delete detaches the connection and its selected-zone grants.
func (s *Service) Delete(ctx context.Context, actor authz.Principal, environmentID, id uuid.UUID) error {
	if environmentID == uuid.Nil || id == uuid.Nil {
		return ErrServerInput
	}
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		return s.detach(lockContext, actor, environmentID, id)
	})
}

func (s *Service) detach(ctx context.Context, actor authz.Principal, environmentID, id uuid.UUID) error {
	record, err := s.store.ServerByID(ctx, id)
	missing := errors.Is(err, db.ErrServerNotFound)
	if err != nil && !missing {
		return err
	}
	if !missing && (record.EnvironmentID != environmentID || record.ID != id) {
		return ErrServerNotFound
	}
	resource := authz.Server(environmentID, id)
	authorize := resource
	if missing {
		// Server permissions require a live registration. An environment
		// administrator can finish cleanup scoped to this environment and ID.
		authorize = authz.Environment(resource.EnvironmentID)
	}
	if err := s.authorizer.AuthorizeHidden(ctx, actor, authz.RelationAdmin, authorize); err != nil {
		return err
	}
	if missing {
		if _, err := s.store.EnvironmentByID(ctx, environmentID); err != nil {
			if errors.Is(err, db.ErrEnvironmentNotFound) {
				return ErrServerNotFound
			}
			return err
		}
	} else {
		managed := len(record.Members) > 0
		if !managed {
			listeners, err := s.store.TransferListeners(ctx, environmentID, []uuid.UUID{id})
			if err != nil {
				return err
			}
			managed = len(listeners) != 0
		}
		if managed {
			if err := s.authorizeEnvironmentManager(ctx, actor, authz.RelationOwner, environmentID); err != nil {
				return err
			}
		}
		deleteErr := s.store.DeleteServer(ctx, environmentID, id)
		if deleteErr != nil && !errors.Is(deleteErr, db.ErrServerNotFound) {
			return deleteErr
		}
	}
	// A previous attempt can have cleared the last grant before the caller
	// lost the response. Only an authorized, successful cleanup is conclusive.
	_, err = s.relationships.DeleteResourceGrants(ctx, resource)
	if err != nil {
		return errors.Join(ErrCleanupPending, err)
	}
	return nil
}

// A scheduled check can refresh the timestamp during a manual test without
// changing routing evidence. Only identical results can be shared.
func sameHealth(a, b db.ServerRecord) bool {
	return a.StorageConfirmed == b.StorageConfirmed &&
		dereferenceString(a.LastTestStatus) == dereferenceString(b.LastTestStatus) &&
		dereferenceString(a.LastTestCode) == dereferenceString(b.LastTestCode) &&
		dereferenceString(a.DiscoveredDaemonType) == dereferenceString(b.DiscoveredDaemonType) &&
		slices.EqualFunc(a.Members, b.Members, func(x, y db.ServerEndpoint) bool {
			return x.ID == y.ID && x.RouteRevision == y.RouteRevision && x.InvalidBinding == y.InvalidBinding && dereferenceString(x.LastTestStatus) == dereferenceString(y.LastTestStatus) && dereferenceString(x.LastTestCode) == dereferenceString(y.LastTestCode)
		})
}

func (s *Service) persistTestResultAt(ctx context.Context, record db.ServerRecord, result TestResult, touchUpdatedAt bool) (TestResult, error) {
	previous := record
	now := time.Now().UTC()
	record = recordWithTestResult(record, result, now)
	if touchUpdatedAt {
		record.UpdatedAt = now
	}
	var lost []string
	for i, m := range record.Members {
		if i < len(result.Members) && result.Members[i].ID == m.ID && result.Members[i].TransportLost {
			lost = append(lost, m.TargetKey)
		}
	}
	save := func(next db.ServerRecord, revision *db.InventoryRevision) (db.ServerRecord, error) {
		return s.store.UpdateServerDiagnostics(ctx, next, db.ServerDiagnosticsRevision{
			CatalogRevision: revision, LostEndpoints: lost,
			RecoveringSingle: len(next.Members) == 1 && !previous.Members[0].Eligible() && next.Members[0].Eligible(),
			UpdatedAt:        previous.UpdatedAt, ConfigurationUpdatedAt: previous.ConfigurationUpdatedAt, LastTestedAt: previous.LastTestedAt,
			WithdrawStorage:   previous.StorageConfirmed && !next.StorageConfirmed,
			MatchLastTestedAt: !touchUpdatedAt || len(next.Members) > 0, UnchangedHealth: !touchUpdatedAt && sameHealth(previous, next),
		})
	}
	updated, err := save(record, result.CatalogRevision)
	if errors.Is(err, db.ErrServerChanged) {
		if result.CatalogRevision != nil && len(lost) > 0 {
			// Use the original diagnostics guard. A newer health decision wins.
			loss := recordWithTestResult(previous, transportLosses(previous, lost), now)
			if _, lossErr := save(loss, nil); lossErr != nil && !errors.Is(lossErr, db.ErrServerChanged) {
				return TestResult{}, lossErr
			}
		}
		if !touchUpdatedAt {
			return TestResult{}, err
		}
		current, loadErr := s.store.ServerByID(ctx, record.ID)
		if loadErr != nil {
			return TestResult{}, loadErr
		}
		if !current.ConfigurationUpdatedAt.Equal(record.ConfigurationUpdatedAt) || !sameHealth(current, record) {
			return changedConfiguration(current), nil
		}
		updated, err = current, nil
	}
	if err != nil {
		return TestResult{}, err
	}
	result.DaemonType = cloneString(updated.DiscoveredDaemonType)
	result.Version = cloneString(updated.DiscoveredVersion)
	result.Status = dereferenceString(updated.LastTestStatus)
	result.Code = cloneString(updated.LastTestCode)
	if len(updated.Members) == 1 && len(result.Members) == 1 {
		result.Members[0].Status, result.Members[0].Code = result.Status, result.Code
	}
	return result, nil
}

func changedConfiguration(current db.ServerRecord) TestResult {
	return TestResult{Status: "failed", Code: stringPointer("configuration_changed"),
		Detail:     stringPointer("The server configuration changed while the connection test was running"),
		DaemonType: cloneString(current.DiscoveredDaemonType), Version: cloneString(current.DiscoveredVersion)}
}

func recordWithTestResult(record db.ServerRecord, result TestResult, testedAt time.Time) db.ServerRecord {
	if result.StorageConflict {
		record.StorageConfirmed = false
	}
	record.Members = slices.Clone(record.Members)
	for i := range record.Members {
		if i < len(result.Members) && record.Members[i].ID == result.Members[i].ID && result.Members[i].Status != "" {
			m := &record.Members[i]
			if m.Eligible() && result.Members[i].Status != "passed" {
				m.RouteRevision++
			}
			m.LastTestStatus, m.LastTestCode, m.LastTestedAt = stringPointer(result.Members[i].Status), result.Members[i].Code, &testedAt
		}
	}
	record.DiscoveredDaemonType, record.DiscoveredVersion = cloneString(result.DaemonType), cloneString(result.Version)
	record.LastTestStatus, record.LastTestCode, record.LastTestedAt = stringPointer(result.Status), cloneString(result.Code), &testedAt
	return record
}

func failedProbeResult(err error) TestResult {
	var deferred *providerlimit.Deferred
	if errors.As(err, &deferred) {
		return TestResult{Deferred: deferred}
	}
	code := probeErrorCode(err)
	detail := "DNS connection test failed"
	return TestResult{Status: "failed", Code: &code, Detail: &detail, TransportLost: TransportFailure(err)}
}

func probeErrorCode(err error) string {
	switch {
	case errors.Is(err, connector.ErrAuthentication):
		return "authentication_failed"
	case errors.Is(err, connector.ErrUnsupported):
		return "unsupported"
	case errors.Is(err, connector.ErrMalformed):
		return "malformed_response"
	case errors.Is(err, connector.ErrTimeout):
		return "timeout"
	case errors.Is(err, connector.ErrTLS):
		return "tls_failure"
	case errors.Is(err, connector.ErrInvalidServer), errors.Is(err, connector.ErrInvalidServerURL), errors.Is(err, connector.ErrInvalidServerTLS):
		return "invalid_server"
	default:
		return "unavailable"
	}
}

func stringPointer(value string) *string {
	return &value
}

func dereferenceString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func (s *Service) providerDescription(id string) connector.Description {
	if provider := s.registry.provider(id); provider != nil {
		return provider.Describe()
	}
	return connector.Description{ID: id, Name: id}
}

func publicSettings(fields []connector.ConnectionField, endpoint db.ServerEndpoint) (map[string]string, []string) {
	settings := make(map[string]string)
	configured := make([]string, 0, len(fields))
	for _, field := range fields {
		if field.Secret {
			if _, stored := endpoint.EncryptedSecrets[field.Key]; stored {
				configured = append(configured, field.Key)
			}
		} else if value := endpoint.Settings[field.Key]; value != "" {
			configured = append(configured, field.Key)
			if !field.WriteOnly {
				settings[field.Key] = value
			}
		}
	}
	return settings, configured
}

func (s *Service) serverFromRecord(record db.ServerRecord) Server {
	description := s.providerDescription(record.ProviderID)
	settings, configured := publicSettings(description.ConnectionFields, record.Endpoint())
	out := Server{SharedStorage: description.SharedStorage, Transfers: description.Transfers,
		Provider: record.ProviderID, ProviderName: description.Name, ConfiguredFields: configured,
		ID: record.ID, EnvironmentID: record.EnvironmentID, Name: record.Name,
		Settings: settings, CredentialConfigured: len(record.EncryptedSecrets) != 0,
		DiscoveredDaemonType: cloneString(record.DiscoveredDaemonType), DiscoveredVersion: cloneString(record.DiscoveredVersion),
		LastTestStatus: cloneString(record.LastTestStatus), LastTestCode: cloneString(record.LastTestCode), LastTestedAt: cloneTime(record.LastTestedAt),
		CreatedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt,
	}
	for _, member := range record.Members {
		out.Endpoints = append(out.Endpoints, EndpointSummary{ID: member.ID, Name: member.Name})
		out.CredentialConfigured = out.CredentialConfigured || len(member.EncryptedSecrets) != 0
		out.Degraded = out.Degraded || dereferenceString(member.LastTestStatus) == "failed"
	}
	out.Degraded = out.Degraded && dereferenceString(out.LastTestStatus) == "passed"
	return out
}

func cloneString(value *string) *string {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}

func cloneTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}

// readScope resolves effective model decisions for hierarchy visibility and
// zone collection reads. Mutations authorize their resource separately.
type readScope struct {
	ceilings      map[uuid.UUID][]string
	environmentID uuid.UUID
	role          authz.Relation
	servers       map[uuid.UUID]struct{}
	roles         map[authz.Resource]authz.Relation
}

func (s *Service) readServer(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) (db.ServerRecord, readScope, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return db.ServerRecord{}, readScope{}, ErrServerInput
	}
	scope, err := s.readScope(ctx, actor, authz.Server(environmentID, serverID))
	if err != nil {
		return db.ServerRecord{}, readScope{}, err
	}
	if !scope.serverVisible(serverID) {
		return db.ServerRecord{}, readScope{}, authz.ErrNotFound
	}
	record, err := s.serverRecord(ctx, environmentID, serverID)
	return record, scope, err
}

func (s *Service) readScope(ctx context.Context, actor authz.Principal, resource authz.Resource) (readScope, error) {
	ctx, err := s.authorizer.Admit(ctx, actor)
	if err != nil {
		return readScope{}, err
	}
	role, err := s.relationships.ResourceRole(ctx, actor, resource)
	if err != nil {
		return readScope{}, err
	}
	scope := readScope{environmentID: resource.EnvironmentID, role: role, ceilings: authz.CredentialCeilings(ctx, actor, resource.EnvironmentID)}
	// OpenFGA resolves the credential ceiling on the requested server.
	// Discover narrower roles when they can add visibility or raise a role.
	needsServerRoles := resource.Kind == authz.ResourceEnvironment && actor.UsesPersonalCredential()
	if role == authz.RelationOwner || role == authz.RelationAdmin && !needsServerRoles {
		return scope, nil
	}
	scope.roles, err = s.relationships.ListEnvironmentPaths(ctx, actor, resource.EnvironmentID)
	if err != nil {
		return readScope{}, err
	}
	if role != "" {
		return scope, nil
	}
	scope.servers = make(map[uuid.UUID]struct{})
	for path := range scope.roles {
		scope.servers[path.ServerID] = struct{}{}
	}
	return scope, nil
}

func (scope readScope) serverVisible(serverID uuid.UUID) bool {
	_, scoped := scope.servers[serverID]
	return scope.role != "" || scoped
}

func (scope readScope) serverRole(serverID uuid.UUID) authz.Relation {
	return cmp.Or(scope.roles[authz.Server(scope.environmentID, serverID)], scope.role)
}
