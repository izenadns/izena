package server

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/pdns"
	"github.com/izenadns/izena/internal/secrets"
)

var (
	ErrServerNotFound   = errors.New("PowerDNS server not found")
	ErrServerConflict   = errors.New("PowerDNS server conflicts with existing state")
	ErrServerInput      = errors.New("invalid PowerDNS server input")
	ErrServerCredential = errors.New("PowerDNS server credential is unavailable")
	ErrServerChanged    = errors.New("PowerDNS server changed while update was running")
)

const (
	maxServerNameLength   = 200
	defaultServerPageSize = 50
	maxServerPageSize     = 100
	maxAPIKeyLength       = 4096
	maxCABundleLength     = 65536
)

// Server is the sanitized server model returned to transport callers. It has
// no plaintext credential or encrypted envelope fields.
type Server struct {
	ID                   uuid.UUID
	EnvironmentID        uuid.UUID
	Name                 string
	BaseURL              string
	ServerID             string
	APIKeyConfigured     bool
	CABundleConfigured   bool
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

// Zone pairs live PowerDNS state with the authority used to include it in a
// server's zone collection.
type Zone struct {
	pdns.Zone
	Role authz.Relation
}

type CreateInput struct {
	Name        string
	BaseURL     string
	ServerID    string
	APIKey      string
	CABundlePEM string
}

type UpdateInput struct {
	Name        *string
	APIKey      *string
	CABundlePEM *string
}

type TestResult struct {
	Status     string
	Code       *string
	Detail     *string
	DaemonType *string
	Version    *string
}

// Client is the project-owned PowerDNS adapter used for server administration.
type Client interface {
	pdns.ZoneMutator
	Probe(context.Context) (pdns.Profile, error)
}

type ClientFactory interface {
	New(pdns.Config) (Client, error)
}

type ClientFactoryFunc func(pdns.Config) (Client, error)

func (f ClientFactoryFunc) New(config pdns.Config) (Client, error) {
	if f == nil {
		return nil, pdns.ErrInvalidServer
	}
	return f(config)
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
	store          Store
	locker         locking.Locker
	authorizer     authorizer
	relationships  serverRelationships
	masterKey      secrets.MasterKey
	clients        ClientFactory
	clientTimeout  time.Duration
	actionTimeout  time.Duration
	maxIdleConns   int
	maxIdlePerHost int
}

type Options struct {
	ClientTimeout  time.Duration
	ActionTimeout  time.Duration
	MaxIdleConns   int
	MaxIdlePerHost int
}

func NewService(store Store, authorizer authorizer, relationships serverRelationships, locker locking.Locker, masterKey secrets.MasterKey, clients ClientFactory, options Options) (*Service, error) {
	if store == nil || authorizer == nil || relationships == nil || locker == nil || clients == nil {
		return nil, ErrInvalidServer
	}
	service := &Service{
		store: store, authorizer: authorizer, relationships: relationships, locker: locker, masterKey: masterKey, clients: clients,
		clientTimeout: options.ClientTimeout,
		actionTimeout: options.ActionTimeout, maxIdleConns: options.MaxIdleConns, maxIdlePerHost: options.MaxIdlePerHost,
	}
	return service, nil
}

// ListZones filters live PowerDNS state and projects roles from the same
// request scope, resolved before loading credentials.
func (s *Service) ListZones(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) ([]Zone, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil {
		return nil, ErrServerInput
	}
	scope, err := s.readScope(ctx, actor, environmentID)
	if err != nil {
		return nil, err
	}
	serverKey := serverID.String()
	if !scope.serverVisible(serverKey) {
		return nil, authz.ErrNotFound
	}
	client, err := s.clientForRecord(ctx, environmentID, serverID)
	if err != nil {
		return nil, err
	}
	zones, err := client.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]Zone, 0, len(zones))
	for _, zone := range zones {
		role := scope.zoneRole(serverKey, zone.ID)
		if role == "" {
			continue
		}
		target := authz.ZoneTarget{ServerID: serverKey, ZoneID: zone.ID}
		if !target.Valid() {
			return nil, ErrServerInput
		}
		result = append(result, Zone{Zone: zone, Role: role})
	}
	return result, nil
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
		record, err := s.store.PDNSServerByID(ctx, serverID)
		if errors.Is(err, db.ErrPDNSServerNotFound) {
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
		zones, err := client.ListZones(ctx)
		if err != nil {
			return false, err
		}
		requested := byServer[serverID]
		for _, zone := range zones {
			delete(requested, zone.ID)
		}
		if len(requested) != 0 {
			return false, nil
		}
	}
	return true, nil
}

func (s *Service) Create(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, input CreateInput) (Server, error) {
	if environmentID == uuid.Nil {
		return Server{}, ErrServerInput
	}
	name, baseURL, serverID, apiKey, caBundle, err := normalizeCreateInput(input)
	if err != nil {
		return Server{}, err
	}
	if err := s.authorizeCreate(ctx, actor, environmentID); err != nil {
		return Server{}, err
	}
	record := db.PDNSServerRecord{
		ID: uuid.New(), EnvironmentID: environmentID, Name: name, BaseURL: baseURL, ServerID: serverID,
		CABundlePEM: optionalString(caBundle),
	}
	if _, err := pdns.NewClient(s.clientConfig(record, apiKey)); err != nil {
		return Server{}, ErrServerInput
	}
	envelope, err := s.masterKey.Encrypt([]byte(apiKey), serverAAD(record.ID))
	if err != nil {
		return Server{}, errors.Join(ErrServerInput, err)
	}
	record.APIKeyVersion, record.APIKeyNonce, record.APIKeyCiphertext = int16(envelope.Version), envelope.Nonce, envelope.Ciphertext
	result := s.probeRecord(ctx, record, apiKey)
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

func (s *Service) insert(ctx context.Context, record db.PDNSServerRecord) (Server, error) {
	record, err := s.store.CreatePDNSServer(ctx, record)
	if errors.Is(err, db.ErrPDNSServerConflict) {
		return Server{}, ErrServerConflict
	}
	if err != nil {
		return Server{}, err
	}
	return serverFromRecord(record), nil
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
	records, total, err := s.store.ListPDNSServersByEnvironment(ctx, environmentID, allowedIDs, limit, offset)
	if err != nil {
		return ServerPage{}, err
	}
	page := ServerPage{Items: make([]Server, 0, len(records)), Total: total, Limit: limit, Offset: offset}
	for _, record := range records {
		id := record.ID.String()
		if record.EnvironmentID != environmentID || !scope.serverVisible(id) {
			return ServerPage{}, authz.ErrAuthorizationStore
		}
		value := serverFromRecord(record)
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
	record, err := s.store.PDNSServerByID(ctx, id)
	if errors.Is(err, db.ErrPDNSServerNotFound) {
		return Server{}, ErrServerNotFound
	}
	if err != nil {
		return Server{}, err
	}
	if record.EnvironmentID != environmentID {
		return Server{}, ErrServerNotFound
	}
	value := serverFromRecord(record)
	value.Role = scope.serverRole(id.String())
	return value, nil
}

func (s *Service) Update(ctx context.Context, actor authz.Principal, environmentID, id uuid.UUID, input UpdateInput) (Server, error) {
	if environmentID == uuid.Nil || id == uuid.Nil || input.Name == nil && input.APIKey == nil && input.CABundlePEM == nil {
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
	record, err := s.store.PDNSServerByID(ctx, id)
	if errors.Is(err, db.ErrPDNSServerNotFound) {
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
	if record.Name == "" || !utf8.ValidString(record.Name) || utf8.RuneCountInString(record.Name) > maxServerNameLength || strings.ContainsAny(record.Name, "\r\n\x00") {
		return Server{}, ErrServerInput
	}
	if input.APIKey != nil {
		if *input.APIKey == "" || len(*input.APIKey) > maxAPIKeyLength || strings.ContainsAny(*input.APIKey, "\r\n\x00") {
			return Server{}, ErrServerInput
		}
		envelope, encryptErr := s.masterKey.Encrypt([]byte(*input.APIKey), serverAAD(record.ID))
		if encryptErr != nil {
			return Server{}, errors.Join(ErrServerCredential, encryptErr)
		}
		record.APIKeyVersion, record.APIKeyNonce, record.APIKeyCiphertext = int16(envelope.Version), envelope.Nonce, envelope.Ciphertext
	}
	if input.CABundlePEM != nil {
		caBundle := *input.CABundlePEM
		if len(caBundle) > maxCABundleLength || strings.ContainsAny(caBundle, "\x00") {
			return Server{}, ErrServerInput
		}
		record.CABundlePEM = optionalString(caBundle)
	}
	if _, err := pdns.NewClient(s.clientConfig(record, "")); err != nil {
		return Server{}, ErrServerInput
	}
	record.UpdatedAt = time.Now().UTC()
	var updated db.PDNSServerRecord
	if input.APIKey != nil {
		record.ConfigurationUpdatedAt = record.UpdatedAt
		updated, err = s.store.UpdatePDNSServer(ctx, record, expectedUpdatedAt, expectedConfigurationUpdatedAt)
	} else {
		updated, err = s.store.UpdatePDNSServerMetadata(ctx, record, db.PDNSServerMetadataChanges{
			NameSet: input.Name != nil, CABundleSet: input.CABundlePEM != nil,
		})
	}
	if errors.Is(err, db.ErrPDNSServerConflict) {
		return Server{}, ErrServerConflict
	}
	if errors.Is(err, db.ErrPDNSServerNotFound) {
		return Server{}, ErrServerNotFound
	}
	if errors.Is(err, db.ErrPDNSServerChanged) {
		return Server{}, ErrServerChanged
	}
	if err != nil {
		return Server{}, err
	}
	return serverFromRecord(updated), nil
}

func (s *Service) Test(ctx context.Context, actor authz.Principal, environmentID, id uuid.UUID) (TestResult, error) {
	if environmentID == uuid.Nil || id == uuid.Nil {
		return TestResult{}, ErrServerInput
	}
	if err := s.authorizer.AuthorizeHidden(ctx, actor, authz.PermissionManageServer, authz.Server(id.String())); err != nil {
		return TestResult{}, err
	}
	record, err := s.store.PDNSServerByID(ctx, id)
	if errors.Is(err, db.ErrPDNSServerNotFound) {
		return TestResult{}, ErrServerNotFound
	}
	if err != nil {
		return TestResult{}, err
	}
	if record.EnvironmentID != environmentID {
		return TestResult{}, ErrServerNotFound
	}
	apiKey, err := s.decryptAPIKey(record)
	if err != nil {
		return TestResult{}, err
	}
	return s.persistTestResultAt(ctx, record, s.probeRecord(ctx, record, apiKey), true)
}

func (s *Service) probeRecord(ctx context.Context, record db.PDNSServerRecord, apiKey string) TestResult {
	client, err := s.clients.New(s.clientConfig(record, apiKey))
	if err != nil || client == nil {
		return TestResult{Status: "failed", Code: stringPointer("invalid_server"), Detail: stringPointer("The server configuration is invalid")}
	}
	profile, probeErr := client.Probe(ctx)
	result := TestResult{Status: "passed", Code: stringPointer("ok"), DaemonType: stringPointer(profile.DaemonType), Version: stringPointer(profile.Version)}
	if probeErr != nil {
		result = failedProbeResult(probeErr)
	}
	return result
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
	record, err := s.store.PDNSServerByID(ctx, id)
	missing := errors.Is(err, db.ErrPDNSServerNotFound)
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
		deleteErr := s.store.DeletePDNSServer(ctx, environmentID, id)
		if deleteErr != nil && !errors.Is(deleteErr, db.ErrPDNSServerNotFound) {
			return deleteErr
		}
	}
	removed, err := s.relationships.DeleteServerZoneGrants(ctx, environmentID.String(), id.String())
	if err == nil && missing && !removed {
		return ErrServerNotFound
	}
	return err
}

func (s *Service) persistTestResultAt(ctx context.Context, record db.PDNSServerRecord, result TestResult, touchUpdatedAt bool) (TestResult, error) {
	observedAt := record.LastTestedAt
	expectedConfigurationUpdatedAt := record.ConfigurationUpdatedAt
	now := time.Now().UTC()
	record = recordWithTestResult(record, result, now)
	if touchUpdatedAt {
		record.UpdatedAt = now
	}
	updated, err := s.store.UpdatePDNSServerDiagnostics(ctx, record, db.PDNSServerDiagnosticsRevision{ConfigurationUpdatedAt: expectedConfigurationUpdatedAt, LastTestedAt: observedAt, MatchLastTestedAt: !touchUpdatedAt})
	if errors.Is(err, db.ErrPDNSServerChanged) {
		if !touchUpdatedAt {
			// Newer diagnostics, configuration changes, or deletion supersede
			// background work; there is no response to reconstruct.
			return TestResult{}, nil
		}
		current, loadErr := s.store.PDNSServerByID(ctx, record.ID)
		if errors.Is(loadErr, db.ErrPDNSServerNotFound) {
			return TestResult{}, ErrServerNotFound
		}
		if loadErr != nil {
			return TestResult{}, loadErr
		}
		code := "configuration_changed"
		detail := "The server configuration changed while the connection test was running"
		return TestResult{Status: "failed", Code: &code, Detail: &detail, DaemonType: cloneString(current.DiscoveredDaemonType), Version: cloneString(current.DiscoveredVersion)}, nil
	}
	if errors.Is(err, db.ErrPDNSServerNotFound) {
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

func recordWithTestResult(record db.PDNSServerRecord, result TestResult, testedAt time.Time) db.PDNSServerRecord {
	record.DiscoveredDaemonType, record.DiscoveredVersion = cloneString(result.DaemonType), cloneString(result.Version)
	record.LastTestStatus, record.LastTestCode, record.LastTestedAt = stringPointer(result.Status), cloneString(result.Code), &testedAt
	return record
}

func failedProbeResult(err error) TestResult {
	code := probeErrorCode(err)
	detail := "PowerDNS connection test failed"
	return TestResult{Status: "failed", Code: &code, Detail: &detail}
}

func probeErrorCode(err error) string {
	switch {
	case errors.Is(err, pdns.ErrAuthentication):
		return "authentication_failed"
	case errors.Is(err, pdns.ErrUnsupported):
		return "unsupported"
	case errors.Is(err, pdns.ErrMalformed):
		return "malformed_response"
	case errors.Is(err, pdns.ErrTimeout):
		return "timeout"
	case errors.Is(err, pdns.ErrTLS):
		return "tls_failure"
	case errors.Is(err, pdns.ErrInvalidServer), errors.Is(err, pdns.ErrInvalidServerURL), errors.Is(err, pdns.ErrInvalidServerTLS):
		return "invalid_server"
	default:
		return "unavailable"
	}
}

func (s *Service) decryptAPIKey(record db.PDNSServerRecord) (string, error) {
	if record.APIKeyVersion != int16(secrets.CurrentEnvelopeVersion) {
		return "", errors.Join(ErrServerCredential, secrets.ErrUnsupportedVersion)
	}
	plaintext, err := s.masterKey.Decrypt(secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: record.APIKeyNonce, Ciphertext: record.APIKeyCiphertext}, serverAAD(record.ID))
	if err != nil {
		return "", errors.Join(ErrServerCredential, err)
	}
	return string(plaintext), nil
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

func serverAAD(id uuid.UUID) []byte {
	return []byte("pdns-server/" + id.String() + "/api-key")
}

func normalizeCreateInput(input CreateInput) (string, string, string, string, string, error) {
	name := strings.TrimSpace(input.Name)
	serverID := strings.TrimSpace(input.ServerID)
	apiKey := input.APIKey
	caBundle := input.CABundlePEM
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxServerNameLength || strings.ContainsAny(name, "\r\n\x00") {
		return "", "", "", "", "", ErrServerInput
	}
	if serverID == "" || !utf8.ValidString(serverID) || len(serverID) > 255 || strings.ContainsAny(serverID, "\r\n\x00") {
		return "", "", "", "", "", ErrServerInput
	}
	if apiKey == "" || len(apiKey) > maxAPIKeyLength || strings.ContainsAny(apiKey, "\r\n\x00") {
		return "", "", "", "", "", ErrServerInput
	}
	if len(caBundle) > maxCABundleLength || strings.ContainsAny(caBundle, "\x00") {
		return "", "", "", "", "", ErrServerInput
	}
	normalizedURL, err := pdns.NormalizeBaseURL(input.BaseURL)
	if err != nil {
		return "", "", "", "", "", ErrServerInput
	}
	return name, normalizedURL, serverID, apiKey, caBundle, nil
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func serverFromRecord(record db.PDNSServerRecord) Server {
	return Server{
		ID: record.ID, EnvironmentID: record.EnvironmentID, Name: record.Name, BaseURL: record.BaseURL, ServerID: record.ServerID,
		APIKeyConfigured:     len(record.APIKeyNonce) > 0 && len(record.APIKeyCiphertext) > 0,
		CABundleConfigured:   record.CABundlePEM != nil && *record.CABundlePEM != "",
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
