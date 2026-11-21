package server

import (
	"context"
	"errors"
	"maps"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/secrets"
)

var (
	ErrServerNotFound   = errors.New("DNS server not found")
	ErrServerConflict   = errors.New("DNS server conflicts with existing state")
	ErrServerInput      = errors.New("invalid DNS server input")
	ErrServerCredential = errors.New("DNS server credential is unavailable")
	ErrServerChanged    = errors.New("DNS server changed while update was running")
)

const (
	maxServerNameLength   = 200
	defaultServerPageSize = 50
	maxServerPageSize     = 100
)

// Server is the sanitized server model returned to transport callers. It has
// no plaintext credential or encrypted envelope fields.
type Server struct {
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

// Zone pairs live DNS state with the authority used to include it in a
// server's zone collection.
type Zone struct {
	Records []connector.IndividualRecord
	connector.Zone
	Role authz.Relation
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
	Status     string
	Code       *string
	Detail     *string
	DaemonType *string
	Version    *string
}

type serverRelationships interface {
	DeleteServerZoneGrants(context.Context, string, string) (bool, error)
	ListPrincipalScopedGrants(context.Context, authz.Principal, string) ([]authz.ScopedRole, error)
	EnvironmentRoles(context.Context, authz.Principal, []string) (map[string]authz.Relation, error)
}

type authorizer interface {
	Admit(context.Context, authz.Principal) (context.Context, error)
	Authorize(context.Context, authz.Principal, authz.Permission, authz.Resource) error
	AuthorizeHidden(context.Context, authz.Principal, authz.Permission, authz.Resource) error
	AuthorizeZone(context.Context, authz.Principal, authz.Permission, string, authz.ZoneTarget) error
	AuthorizeZoneRead(context.Context, authz.Principal, string, authz.ZoneTarget) (authz.Relation, error)
}

type Service struct {
	store         Store
	locker        locking.Locker
	authorizer    authorizer
	relationships serverRelationships
	masterKey     secrets.MasterKey
	registry      *Registry
}

func NewService(store Store, authorizer authorizer, relationships serverRelationships, locker locking.Locker, masterKey secrets.MasterKey, registry *Registry) (*Service, error) {
	if store == nil || authorizer == nil || relationships == nil || locker == nil || registry == nil {
		return nil, ErrInvalidServer
	}
	return &Service{
		store: store, authorizer: authorizer, relationships: relationships,
		locker: locker, masterKey: masterKey, registry: registry,
	}, nil
}

// ZoneTargetsExist validates selected-zone grants against live DNS on only
// the submitted servers. The caller holds the shared membership mutation lock.
func (s *Service) ZoneTargetsExist(ctx context.Context, environmentID uuid.UUID, targets []authz.ZoneTarget) (bool, error) {
	if environmentID == uuid.Nil || len(targets) == 0 || len(targets) > 100 {
		return false, ErrServerInput
	}
	byServer := make(map[uuid.UUID]map[string]struct{})
	serverIDs := make([]uuid.UUID, 0)
	for _, target := range targets {
		serverID, err := uuid.Parse(target.ServerID)
		if err != nil || serverID == uuid.Nil || !target.Valid() {
			return false, ErrServerInput
		}
		if byServer[serverID] == nil {
			byServer[serverID] = make(map[string]struct{})
			serverIDs = append(serverIDs, serverID)
		}
		byServer[serverID][target.ZoneID] = struct{}{}
	}
	for _, serverID := range serverIDs {
		record, err := s.store.ServerByID(ctx, serverID)
		if errors.Is(err, db.ErrServerNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if record.EnvironmentID != environmentID {
			return false, nil
		}
		client, err := s.clientFromRecord(record)
		if err != nil {
			return false, err
		}
		for zoneID := range byServer[serverID] {
			if err := client.CheckZoneExists(ctx, zoneID); errors.Is(err, connector.ErrNotFound) {
				return false, nil
			} else if err != nil {
				return false, err
			}
		}
	}
	return true, nil
}

func (s *Service) Create(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, input CreateInput) (Server, error) {
	if environmentID == uuid.Nil {
		return Server{}, ErrServerInput
	}
	name := strings.TrimSpace(input.Name)
	if !validConnectionName(name) {
		return Server{}, ErrServerInput
	}
	if err := s.authorizeCreate(ctx, actor, environmentID); err != nil {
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
	result := s.probeRecord(ctx, record, config.Secrets, 0)
	now := time.Now().UTC()
	record = recordWithTestResult(record, result, now)
	record.CreatedAt, record.UpdatedAt, record.ConfigurationUpdatedAt = now, now, now
	var created Server
	err = s.locker.Lock(ctx, func(ctx context.Context) error {
		if err := s.authorizeCreate(ctx, actor, environmentID); err != nil {
			return err
		}
		var err error
		created, err = s.insert(ctx, record)
		return err
	})
	return created, err
}

func (s *Service) authorizeCreate(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) error {
	if err := s.authorizer.Authorize(ctx, actor, authz.PermissionManageEnvironment, authz.Environment(environmentID.String())); err != nil {
		return err
	}
	_, err := s.store.EnvironmentByID(ctx, environmentID)
	return err
}

func (s *Service) insert(ctx context.Context, record db.ServerRecord) (Server, error) {
	record, err := s.store.CreateServer(ctx, record)
	if errors.Is(err, db.ErrServerConflict) {
		return Server{}, ErrServerConflict
	}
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
	scope, err := s.readScope(ctx, actor, environmentID)
	if err != nil {
		return ServerPage{}, err
	}
	if !scope.environmentVisible() {
		return ServerPage{}, authz.ErrNotFound
	}
	if _, err := s.store.EnvironmentByID(ctx, environmentID); err != nil {
		return ServerPage{}, err
	}
	var allowedIDs []uuid.UUID
	if scope.environmentRole == "" {
		allowedIDs = make([]uuid.UUID, 0, len(scope.servers))
		for serverID := range scope.servers {
			id, err := uuid.Parse(serverID)
			if err != nil || id == uuid.Nil || id.String() != serverID {
				return ServerPage{}, authz.ErrAuthorizationStore
			}
			allowedIDs = append(allowedIDs, id)
		}
	}
	records, total, err := s.store.ListServersByEnvironment(ctx, environmentID, allowedIDs, limit, offset)
	if err != nil {
		return ServerPage{}, err
	}
	page := ServerPage{Items: make([]Server, 0, len(records)), Total: total, Limit: limit, Offset: offset}
	for _, record := range records {
		id := record.ID.String()
		if record.EnvironmentID != environmentID || !scope.serverVisible(id) {
			return ServerPage{}, authz.ErrAuthorizationStore
		}
		value := s.serverFromRecord(record)
		value.Role = scope.serverRole(id)
		page.Items = append(page.Items, value)
	}
	return page, nil
}

func (s *Service) Get(ctx context.Context, actor authz.Principal, environmentID, id uuid.UUID) (Server, error) {
	if environmentID == uuid.Nil || id == uuid.Nil {
		return Server{}, ErrServerInput
	}
	scope, err := s.readScope(ctx, actor, environmentID)
	if err != nil {
		return Server{}, err
	}
	if !scope.serverVisible(id.String()) {
		return Server{}, authz.ErrNotFound
	}
	record, err := s.store.ServerByID(ctx, id)
	if errors.Is(err, db.ErrServerNotFound) {
		return Server{}, ErrServerNotFound
	}
	if err != nil {
		return Server{}, err
	}
	if record.EnvironmentID != environmentID {
		return Server{}, ErrServerNotFound
	}
	value := s.serverFromRecord(record)
	value.Role = scope.serverRole(id.String())
	return value, nil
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
	if err := s.authorizer.AuthorizeHidden(ctx, actor, authz.PermissionManageServer, authz.Server(id.String())); err != nil {
		return Server{}, err
	}
	record, err := s.store.ServerByID(ctx, id)
	if errors.Is(err, db.ErrServerNotFound) {
		return Server{}, ErrServerNotFound
	}
	if err != nil {
		return Server{}, err
	}
	if record.EnvironmentID != environmentID {
		return Server{}, ErrServerNotFound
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
	if errors.Is(err, db.ErrServerConflict) {
		return Server{}, ErrServerConflict
	}
	if errors.Is(err, db.ErrServerNotFound) {
		return Server{}, ErrServerNotFound
	}
	if errors.Is(err, db.ErrServerChanged) {
		return Server{}, ErrServerChanged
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
	if err := s.authorizer.AuthorizeHidden(ctx, actor, authz.PermissionManageServer, authz.Server(id.String())); err != nil {
		return TestResult{}, err
	}
	record, err := s.store.ServerByID(ctx, id)
	if errors.Is(err, db.ErrServerNotFound) {
		return TestResult{}, ErrServerNotFound
	}
	if err != nil {
		return TestResult{}, err
	}
	if record.EnvironmentID != environmentID {
		return TestResult{}, ErrServerNotFound
	}
	credentials, err := s.decryptConnectionSecrets(record)
	if err != nil {
		return TestResult{}, err
	}
	return s.persistTestResultAt(ctx, record, s.probeRecord(ctx, record, credentials, 0), true)
}

func (s *Service) probeRecord(ctx context.Context, record db.ServerRecord, credentials map[string]string, backgroundTimeout time.Duration) TestResult {
	client, err := s.connect(record, credentials)
	if err != nil || client == nil {
		return TestResult{Status: "failed", Code: stringPointer("invalid_server"), Detail: stringPointer("The server configuration is invalid")}
	}
	profile, probeErr := probeConnection(ctx, client, backgroundTimeout)
	result := TestResult{Status: "passed", Code: stringPointer("ok"), DaemonType: stringPointer(profile.DaemonType), Version: stringPointer(profile.Version)}
	if probeErr != nil {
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
	if missing {
		// Server permissions require a live registration. An environment
		// administrator can finish cleanup scoped to this environment and ID.
		if err := s.authorizer.AuthorizeHidden(ctx, actor, authz.PermissionManageEnvironment, authz.Environment(environmentID.String())); err != nil {
			return err
		}
	} else {
		if record.EnvironmentID != environmentID {
			return ErrServerNotFound
		}
		if err := s.authorizer.AuthorizeHidden(ctx, actor, authz.PermissionManageServer, authz.Server(id.String())); err != nil {
			return err
		}
	}
	if !missing {
		deleteErr := s.store.DeleteServer(ctx, environmentID, id)
		if deleteErr != nil && !errors.Is(deleteErr, db.ErrServerNotFound) {
			return deleteErr
		}
	}
	removed, err := s.relationships.DeleteServerZoneGrants(ctx, environmentID.String(), id.String())
	if err == nil && missing && !removed {
		return ErrServerNotFound
	}
	return err
}

func (s *Service) persistTestResultAt(ctx context.Context, record db.ServerRecord, result TestResult, touchUpdatedAt bool) (TestResult, error) {
	observedAt := record.LastTestedAt
	expectedConfigurationUpdatedAt := record.ConfigurationUpdatedAt
	now := time.Now().UTC()
	record = recordWithTestResult(record, result, now)
	if touchUpdatedAt {
		record.UpdatedAt = now
	}
	updated, err := s.store.UpdateServerDiagnostics(ctx, record, db.ServerDiagnosticsRevision{ConfigurationUpdatedAt: expectedConfigurationUpdatedAt, LastTestedAt: observedAt, MatchLastTestedAt: !touchUpdatedAt})
	if errors.Is(err, db.ErrServerChanged) {
		if !touchUpdatedAt {
			// Newer diagnostics, configuration changes, or deletion supersede
			// background work; there is no response to reconstruct.
			return TestResult{}, nil
		}
		current, loadErr := s.store.ServerByID(ctx, record.ID)
		if errors.Is(loadErr, db.ErrServerNotFound) {
			return TestResult{}, ErrServerNotFound
		}
		if loadErr != nil {
			return TestResult{}, loadErr
		}
		code := "configuration_changed"
		detail := "The server configuration changed while the connection test was running"
		return TestResult{Status: "failed", Code: &code, Detail: &detail, DaemonType: cloneString(current.DiscoveredDaemonType), Version: cloneString(current.DiscoveredVersion)}, nil
	}
	if errors.Is(err, db.ErrServerNotFound) {
		return TestResult{}, ErrServerNotFound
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
	environmentRole authz.Relation
	servers         map[string]serverReadScope
}

type serverReadScope struct {
	role  authz.Relation
	zones map[string]authz.Relation
}

func (s *Service) readScope(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) (readScope, error) {
	ctx, err := s.authorizer.Admit(ctx, actor)
	if err != nil {
		return readScope{}, err
	}
	roles, err := s.relationships.EnvironmentRoles(ctx, actor, []string{environmentID.String()})
	if err != nil {
		return readScope{}, err
	}
	scope := readScope{
		environmentRole: roles[environmentID.String()],
		servers:         make(map[string]serverReadScope),
	}
	if scope.environmentRole != "" && authz.EnvironmentRoleRank(scope.environmentRole) == 0 {
		return readScope{}, authz.ErrAuthorizationStore
	}
	if scope.environmentRole == authz.RelationOwner {
		return scope, nil
	}
	grants, err := s.relationships.ListPrincipalScopedGrants(ctx, actor, environmentID.String())
	if err != nil {
		return readScope{}, err
	}
	for _, grant := range grants {
		if grant.EnvironmentID != environmentID.String() {
			continue
		}
		if grant.ServerID == "" || authz.EnvironmentRoleRank(grant.Relation) == 0 {
			return readScope{}, authz.ErrAuthorizationStore
		}
		server := scope.servers[grant.ServerID]
		if grant.ZoneID == "" {
			server.role = grant.Relation
		} else {
			target := authz.ZoneTarget{ServerID: grant.ServerID, ZoneID: grant.ZoneID}
			if !target.Valid() {
				return readScope{}, authz.ErrAuthorizationStore
			}
			if server.zones == nil {
				server.zones = make(map[string]authz.Relation)
			}
			server.zones[grant.ZoneID] = grant.Relation
		}
		scope.servers[grant.ServerID] = server
	}
	return scope, nil
}

func (scope readScope) environmentVisible() bool {
	return scope.environmentRole != "" || len(scope.servers) > 0
}

func (scope readScope) serverVisible(serverID string) bool {
	_, scoped := scope.servers[serverID]
	return scope.environmentRole != "" || scoped
}

func (scope readScope) serverRole(serverID string) authz.Relation {
	return strongerRole(scope.environmentRole, scope.servers[serverID].role)
}

func (scope readScope) zoneRole(serverID, zoneID string) authz.Relation {
	return strongerRole(scope.serverRole(serverID), scope.servers[serverID].zones[zoneID])
}

func strongerRole(left, right authz.Relation) authz.Relation {
	if authz.EnvironmentRoleRank(right) > authz.EnvironmentRoleRank(left) {
		return right
	}
	return left
}
