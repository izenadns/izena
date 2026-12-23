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

// Server is the sanitized server model returned to transport callers. It has
// no plaintext credential or encrypted envelope fields.
type Server struct {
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
	ReadID      uuid.UUID     `json:"-"`
	CacheTTL    time.Duration `json:"-"`
	ZoneContext string        `json:",omitempty"`
	connector.Zone
	Role           authz.Relation
	Records        []connector.IndividualRecord
	RecordCount    *int64
	RRsetCount     *int64
	ObservedCounts *ObservedZoneCounts
}

type ObservedZoneCounts struct {
	ObservedAt, ExpiresAt time.Time
	RecordCount           int64
	RRsetCount            *int64
}

type ZoneObservations interface {
	AddZoneCounts(ctx context.Context, environmentID, serverID uuid.UUID, zones []Zone)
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
	Deferred   *providerlimit.Deferred `json:"-"`
	Status     string
	Code       *string
	Detail     *string
	DaemonType *string
	Version    *string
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
	pending       chan struct{}
	slots         map[string]providerSlots
	workKey       secrets.MasterKey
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
	return &Service{slots: slots, pending: make(chan struct{}, 64), workKey: workKey, observations: observations,
		store: store, authorizer: authorizer, relationships: relationships,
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
	provider := s.registry.provider(input.Connection.Provider)
	if provider == nil {
		return Server{}, ErrServerInput
	}
	config, err := validateProviderConfiguration(provider, input.Connection, false)
	if err != nil {
		return Server{}, err
	}
	prepared, err := preparedSettings(ctx, provider, config.Settings)
	if err != nil {
		return Server{}, err
	}
	record := db.ServerRecord{
		ID: uuid.New(), EnvironmentID: environmentID, Name: name,
		ProviderID: config.Provider, TargetKey: prepared.TargetKey, Settings: prepared.Settings,
	}
	if err := s.encryptConnectionSecrets(&record, config.Secrets); err != nil {
		return Server{}, err
	}
	result, err := s.testConnection(ctx, record)
	if err != nil {
		return Server{}, err
	}
	now := time.Now().UTC()
	record = recordWithTestResult(record, result, now)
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
	expectedConfigurationUpdatedAt := record.ConfigurationUpdatedAt
	expectedUpdatedAt := record.UpdatedAt
	if input.Name != nil {
		record.Name = strings.TrimSpace(*input.Name)
	}
	if !validConnectionName(record.Name) {
		return Server{}, ErrServerInput
	}
	configurationChanged, err := s.applyConnectionPatch(ctx, &record, input.Connection)
	if err != nil {
		return Server{}, err
	}
	record.UpdatedAt = time.Now().UTC()
	var updated db.ServerRecord
	switch {
	case configurationChanged:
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

func (s *Service) applyConnectionPatch(ctx context.Context, record *db.ServerRecord, input *ProviderConfiguration) (bool, error) {
	if input == nil {
		return false, nil
	}
	provider := s.registry.provider(record.ProviderID)
	if input.Provider != record.ProviderID || provider == nil || len(input.Settings)+len(input.Secrets) == 0 {
		return false, ErrServerInput
	}
	patch, err := validateProviderConfiguration(provider, *input, true)
	if err != nil {
		return false, err
	}
	settings := maps.Clone(record.Settings)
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
	if err != nil || prepared.TargetKey != record.TargetKey {
		return false, ErrServerInput
	}
	changed := !maps.Equal(record.Settings, prepared.Settings) || len(patch.Secrets) != 0
	record.Settings = prepared.Settings
	if len(patch.Secrets) != 0 {
		if err := s.encryptConnectionSecrets(record, patch.Secrets); err != nil {
			return false, err
		}
	}
	return changed, nil
}

func (s *Service) Test(ctx context.Context, actor authz.Principal, environmentID, id uuid.UUID) (TestResult, error) {
	if environmentID == uuid.Nil || id == uuid.Nil {
		return TestResult{}, ErrServerInput
	}
	var record db.ServerRecord
	if err := s.locker.Lock(ctx, func(ctx context.Context) error {
		var err error
		record, err = s.authorizedRecord(ctx, actor, authz.RelationAdmin, environmentID, id)
		return err
	}); err != nil {
		return TestResult{}, err
	}
	result, readErr := s.testConnection(ctx, record)
	err := s.locker.Lock(ctx, func(ctx context.Context) error {
		current, err := s.authorizedRecord(ctx, actor, authz.RelationAdmin, environmentID, id)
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
		result, err = s.persistTestResultAt(ctx, record, result, true)
		return err
	})
	return result, err
}

func (s *Service) probeRecord(ctx context.Context, record db.ServerRecord, credentials map[string]string, backgroundTimeout time.Duration) TestResult {
	client, err := s.connect(record, credentials)
	if err != nil || client == nil {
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
	if !missing {
		deleteErr := s.store.DeleteServer(ctx, environmentID, id)
		if deleteErr != nil && !errors.Is(deleteErr, db.ErrServerNotFound) {
			return deleteErr
		}
	}
	removed, err := s.relationships.DeleteResourceGrants(ctx, resource)
	if err == nil && missing && !removed {
		return ErrServerNotFound
	}
	return err
}

func (s *Service) persistTestResultAt(ctx context.Context, record db.ServerRecord, result TestResult, touchUpdatedAt bool) (TestResult, error) {
	prevStatus := dereferenceString(record.LastTestStatus)
	prevCode := dereferenceString(record.LastTestCode)
	prevDaemon := dereferenceString(record.DiscoveredDaemonType)
	observedAt := record.LastTestedAt
	expectedConfigurationUpdatedAt := record.ConfigurationUpdatedAt
	now := time.Now().UTC()
	record = recordWithTestResult(record, result, now)
	if touchUpdatedAt {
		record.UpdatedAt = now
	}
	unchanged := prevStatus == dereferenceString(record.LastTestStatus) &&
		prevCode == dereferenceString(record.LastTestCode) &&
		prevDaemon == dereferenceString(record.DiscoveredDaemonType)
	updated, err := s.store.UpdateServerDiagnostics(ctx, record, db.ServerDiagnosticsRevision{
		ConfigurationUpdatedAt: expectedConfigurationUpdatedAt, LastTestedAt: observedAt,
		MatchLastTestedAt: !touchUpdatedAt, UnchangedHealth: unchanged,
	})
	if errors.Is(err, db.ErrServerChanged) {
		if !touchUpdatedAt {
			// Newer diagnostics, configuration changes, or deletion supersede
			// background work; there is no response to reconstruct.
			return TestResult{}, nil
		}
		current, loadErr := s.store.ServerByID(ctx, record.ID)
		if loadErr != nil {
			return TestResult{}, loadErr
		}
		return changedConfiguration(current), nil
	}
	if err != nil {
		return TestResult{}, err
	}
	result.DaemonType = cloneString(updated.DiscoveredDaemonType)
	result.Version = cloneString(updated.DiscoveredVersion)
	result.Status = dereferenceString(updated.LastTestStatus)
	result.Code = cloneString(updated.LastTestCode)
	return result, nil
}

func changedConfiguration(current db.ServerRecord) TestResult {
	return TestResult{Status: "failed", Code: stringPointer("configuration_changed"),
		Detail:     stringPointer("The server configuration changed while the connection test was running"),
		DaemonType: cloneString(current.DiscoveredDaemonType), Version: cloneString(current.DiscoveredVersion)}
}

func recordWithTestResult(record db.ServerRecord, result TestResult, testedAt time.Time) db.ServerRecord {
	record.DiscoveredDaemonType, record.DiscoveredVersion = cloneString(result.DaemonType), cloneString(result.Version)
	record.LastTestStatus, record.LastTestCode, record.LastTestedAt = stringPointer(result.Status), cloneString(result.Code), &testedAt
	return record
}

func failedProbeResult(err error) TestResult {
	code := probeErrorCode(err)
	detail := "DNS connection test failed"
	return TestResult{Status: "failed", Code: &code, Detail: &detail}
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

func (s *Service) serverFromRecord(record db.ServerRecord) Server {
	providerName := record.ProviderID
	configured := make([]string, 0, len(record.Settings)+len(record.EncryptedSecrets))
	publicSettings := make(map[string]string)
	if provider := s.registry.provider(record.ProviderID); provider != nil {
		description := provider.Describe()
		providerName = description.Name
		for _, field := range description.ConnectionFields {
			if field.Secret {
				if _, stored := record.EncryptedSecrets[field.Key]; stored {
					configured = append(configured, field.Key)
				}
			} else if value := record.Settings[field.Key]; value != "" {
				configured = append(configured, field.Key)
				if !field.WriteOnly {
					publicSettings[field.Key] = value
				}
			}
		}
	}
	return Server{
		Provider: record.ProviderID, ProviderName: providerName, ConfiguredFields: configured,
		ID: record.ID, EnvironmentID: record.EnvironmentID, Name: record.Name,
		Settings: publicSettings, CredentialConfigured: len(record.EncryptedSecrets) != 0,
		DiscoveredDaemonType: cloneString(record.DiscoveredDaemonType), DiscoveredVersion: cloneString(record.DiscoveredVersion),
		LastTestStatus: cloneString(record.LastTestStatus), LastTestCode: cloneString(record.LastTestCode), LastTestedAt: cloneTime(record.LastTestedAt),
		CreatedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt,
	}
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
