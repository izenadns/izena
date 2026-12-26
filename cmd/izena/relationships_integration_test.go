//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/providerlimit"
	"github.com/izenadns/izena/internal/server"
)

const sharedRRset = `{"name":"www.example.test.","type":"A","ttl":300,"records":[{"content":"192.0.2.1"}],"comments":[]}`

type sharedProvider struct {
	stubDNS
	offline, loseReply, lagging atomic.Bool
	invalidPeer, deferredPeer   atomic.Bool
	catalogLost, probeOffline   atomic.Bool
	stallPeer                   atomic.Bool
	afterListing                func()
	reads                       [2]atomic.Int32
	writesByMember              [2]atomic.Int32
	flushes                     [2]atomic.Int32
}

func (p *sharedProvider) Describe() connector.Description {
	d := p.stubDNS.Describe()
	d.ID, d.Transfers, d.SharedStorage = "fixture", true, true
	return d
}
func (p *sharedProvider) Connect(config connector.ConnectionConfig) (connector.Client, error) {
	i := 0
	if config.Settings["endpoint"] == "https://b.test" {
		i = 1
	}
	if config.Secrets["token"] == "" {
		return nil, connector.ErrAuthentication
	}
	return &sharedClient{p, i}, nil
}

type sharedClient struct {
	*sharedProvider
	member int
}

func (c *sharedClient) Probe(ctx context.Context) (connector.Profile, error) {
	if c.member == 1 && c.stallPeer.Load() {
		<-ctx.Done()
		return connector.Profile{}, ctx.Err()
	}
	if c.member == 1 && c.deferredPeer.Load() {
		return connector.Profile{}, &providerlimit.Deferred{RetryAfter: time.Minute}
	}
	if c.member == 0 && c.probeOffline.Load() {
		return connector.Profile{}, connector.ErrUnavailable
	}
	return c.stubDNS.Probe(ctx)
}

func (c *sharedClient) Capabilities(context.Context) (connector.ServerCapabilities, error) {
	if c.member == 1 && c.catalogLost.Load() {
		return connector.ServerCapabilities{}, connector.ErrUnavailable
	}
	if c.member == 1 && c.invalidPeer.Load() {
		return connector.ServerCapabilities{}, connector.ErrAuthentication
	}
	return connector.ServerCapabilities{RecordModel: connector.RecordModelRRsets, RecordTypes: []string{"A"}, ZoneKinds: []connector.ZoneKindOption{{ID: "hosted"}}}, nil
}
func (c *sharedClient) ListZonesPage(ctx context.Context, in connector.PageInput) (connector.Page[connector.ZoneMetadata], error) {
	page, err := c.stubDNS.ListZonesPage(ctx, in)
	if err == nil {
		serial := 100 + int64(c.writesByMember[0].Load()+c.writesByMember[1].Load())
		if c.member == 1 && c.lagging.Load() {
			serial--
		}
		page.Items[0].Serial = &serial
		page.Items[0].ID, page.Items[0].Kind = "opaque", "hosted"
		if c.afterListing != nil {
			c.afterListing()
		}
	}
	return page, err
}

func (c *sharedClient) GetZone(_ context.Context, id string) (connector.Zone, error) {
	c.reads[c.member].Add(1)
	if c.offline.Load() && c.member == 1 {
		return connector.Zone{}, connector.ErrUnavailable
	}
	return connector.Zone{ID: id, Name: "example.test.", CacheApex: "example.test.", Kind: "hosted", RRsets: []connector.RRset{}, Capabilities: &connector.ZoneCapabilities{WriteRRsets: true, RecordTypes: []string{"A"}, RecordModel: connector.RecordModelRRsets}}, nil
}
func (c *sharedClient) ReplaceRRset(context.Context, string, connector.RRsetReplaceInput) error {
	c.writesByMember[c.member].Add(1)
	if c.loseReply.Load() {
		return connector.ErrUnavailable
	}
	return nil
}
func (c *sharedClient) GetRRset(_ context.Context, _ string, name, kind string) (connector.RRset, error) {
	return connector.RRset{ZoneName: "example.test.", Name: name, Type: kind, TTL: 300, Records: []connector.Record{{Content: "192.0.2.1"}}}, nil
}
func (c *sharedClient) InvalidateZoneCache(_ context.Context, apex string) error {
	if apex != "example.test." {
		return connector.ErrValidation
	}
	c.flushes[c.member].Add(1)
	return nil
}

func sharedEnvironment(t *testing.T, f *environmentHTTPFixture, name string) string {
	t.Helper()
	res := f.do("POST", "/api/v1/environments", fmt.Sprintf(`{"name":%q}`, name))
	env := decodeResponse[api.Environment](t, apiResponse(t, res, 201))
	path := "/api/v1/environments/" + env.Id.String()
	t.Cleanup(func() { apiResponse(t, f.do("DELETE", path, ""), 204) })
	return path + "/servers"
}

func memberBody(name, revision string) string {
	body := registrationBody(name, "https://"+name+".test", rand.Text())
	return strings.Replace(body, `{`, fmt.Sprintf(`{"revision":%q,"confirm_storage":true,`, revision), 1)
}

func sharedView(t *testing.T, f *environmentHTTPFixture, path string) api.ServerRelationships {
	t.Helper()
	return decodeResponse[api.ServerRelationships](t, apiResponse(t, f.do("GET", path+"/relationships", ""), 200))
}

func storedServer(t *testing.T, f *environmentHTTPFixture, id uuid.UUID) db.ServerRecord {
	t.Helper()
	row, err := f.pool.ServerByID(f.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func repairMember(revision string) string {
	return fmt.Sprintf(`{"revision":%q,"connection":{"provider":"fixture","secrets":{"token":%q}}}`, revision, rand.Text())
}

func TestSharedServerRestart(t *testing.T) {
	provider := &sharedProvider{}
	f := newEnvironmentHTTPFixture(t, provider)
	base := sharedEnvironment(t, f, "Restart checks")
	group := func(first, second string) db.ServerRecord {
		t.Helper()
		a := registerConnector(t, f, base, first, "https://"+first+".test")
		path := base + "/" + a.Id.String()
		body := memberBody(second, sharedView(t, f, path).Revision)
		apiResponse(t, f.do("POST", path+"/members", body), 204)
		return storedServer(t, f, a.Id)
	}
	alias := registerConnector(t, f, base, "Alias", "https://a.test")
	first, other := group("a", "b"), group("c", "d")
	path := base + "/" + first.ID.String()
	zone := path + "/zones/opaque"
	aliasPath := base + "/" + alias.Id.String()
	aliasZone := aliasPath + "/zones/opaque"
	condition := "create." + zoneEditCondition(t, f, zone)
	aliasCondition := "create." + zoneEditCondition(t, f, aliasZone)
	// Advance the shared serial between the two independent catalog reads.
	provider.afterListing = sync.OnceFunc(func() {
		apiResponse(t, f.do("PUT", zone+"/rrsets", sharedRRset, condition), 200)
	})
	if err := f.dependencies.Servers.RevalidateRoutes(f.ctx, []db.ServerRecord{first}, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	current := storedServer(t, f, first.ID)
	if len(current.EligibleEndpoints()) != 2 || provider.writesByMember[0].Load()+provider.writesByMember[1].Load() != 1 {
		t.Fatal("write during startup caused a storage dispute or was replayed")
	}
	single := storedServer(t, f, alias.Id)
	if !single.IsRouteEligible(alias.Id) {
		t.Fatal("expected a passing alias before restart")
	}
	provider.stallPeer.Store(true)
	if err := f.dependencies.Servers.RevalidateRoutes(f.ctx, []db.ServerRecord{single, current, other}, 250*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if healthy := storedServer(t, f, other.ID); len(healthy.EligibleEndpoints()) != 2 {
		t.Fatal("a slow probe disabled another store")
	}
	if storedServer(t, f, alias.Id).IsRouteEligible(alias.Id) {
		t.Fatal("alias bypassed pending group validation")
	}
	apiResponse(t, f.do("PUT", aliasZone+"/rrsets", sharedRRset, aliasCondition), 503)
	// A credential edit and loss of the remaining route can also leave
	// the group with no survivor before the next health sweep.
	provider.stallPeer.Store(false)
	endpoint := path + "/members/" + first.ID.String()
	apiResponse(t, f.do("POST", path+"/test?endpoint_id="+first.ID.String(), ""), 200)
	apiResponse(t, f.do("POST", aliasPath+"/test?endpoint_id="+alias.Id.String(), ""), 200)
	apiResponse(t, f.do("PATCH", endpoint, repairMember(sharedView(t, f, path).Revision)), 204)
	if !storedServer(t, f, alias.Id).IsRouteEligible(alias.Id) {
		t.Fatal("an independent credential was excluded despite a trusted survivor")
	}
	current = storedServer(t, f, first.ID)
	if err := f.dependencies.Servers.MarkTransportLoss(f.ctx, current, current.Members[1].ID); err != nil {
		t.Fatal(err)
	}
	active, err := f.pool.ActiveSharedServers(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range active {
		if row.ID == alias.Id || row.ID == first.ID {
			t.Fatal("an alias survived loss of the last verified group route")
		}
	}
}

func TestZoneRefreshAndPurgeAfterEndpointLoss(t *testing.T) {
	provider := &sharedProvider{}
	f := newEnvironmentHTTPFixture(t, provider)
	base := sharedEnvironment(t, f, "Refresh failover")
	path := base + "/" + registerConnector(t, f, base, "b", "https://b.test").Id.String()
	apiResponse(t, f.do("POST", path+"/members", memberBody("a", sharedView(t, f, path).Revision)), 204)

	provider.offline.Store(true)
	zone := path + "/zones/opaque"
	version := zoneEditCondition(t, f, zone)
	apiResponse(t, f.cachedZone(f.adminPrincipal, zone), 200)
	if provider.reads[1].Load() != 1 || provider.reads[0].Load() != 1 {
		t.Fatal("expected a failed read, a live peer read and reuse of the peer result")
	}
	// Start the workers only for the purge. A first listing can retire an
	// in-flight refresh independently of the endpoint failure under test.
	startBackground(t, f, provider)
	apiResponse(t, f.do("PUT", zone+"/rrsets", sharedRRset, "create."+version), 200)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && (provider.flushes[0].Load() == 0 || provider.flushes[1].Load() == 0) {
		time.Sleep(20 * time.Millisecond)
	}
	if provider.flushes[0].Load() != 1 || provider.flushes[1].Load() != 1 {
		t.Fatal("expected one cache purge per member")
	}
}

func routingAudit(t *testing.T, f *environmentHTTPFixture, id uuid.UUID, res *httptest.ResponseRecorder, action, status string) map[string]string {
	t.Helper()
	var raw []byte
	err := f.auditDB.QueryRowContext(f.ctx, `SELECT details FROM audit_events
			WHERE request_id=$1 AND server_id=$2 AND action=$3 AND status=$4`,
		res.Header().Get(httpserver.RequestIDHeader), id, action, status).Scan(&raw)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func TestSharedServerRouting(t *testing.T) {
	provider := &sharedProvider{}
	f := newEnvironmentHTTPFixture(t, provider)
	base := sharedEnvironment(t, f, "Shared management")
	aliases := sharedEnvironment(t, f, "Alias owner")
	alias := registerConnector(t, f, aliases, "Alias", "https://b.test")
	b := registerConnector(t, f, base, "b", "https://b.test")
	independent := registerConnector(t, f, base, "separate", "https://separate.test")
	path := base + "/" + b.Id.String()
	aliasPath := aliases + "/" + alias.Id.String()
	view := func() api.ServerRelationships { return sharedView(t, f, path) }
	initial := view()
	listeners := fmt.Sprintf(`{"revision":%q,"listeners":["[::ffff:192.0.2.1]:53"]}`, initial.Revision)
	apiResponse(t, f.do("PUT", path+"/transfer-listeners", strings.Replace(listeners, "192.0.2.1", "0.0.0.0", 1)), 400)
	apiResponse(t, f.do("PUT", path+"/transfer-listeners", listeners), 204)
	pending := view()
	if len(pending.Listeners) != 1 || pending.Listeners[0] != "192.0.2.1:53" {
		t.Fatal("transfer listener was not normalized")
	}
	apiResponse(t, f.do("PUT", path+"/transfer-listeners", listeners), 409)
	apiResponse(t, f.do("POST", path+"/members", memberBody("a", initial.Revision)), 409)
	attach := memberBody("a", pending.Revision)
	apiResponse(t, f.do("POST", path+"/members", strings.Replace(attach, "true", "false", 1)), 400)
	apiResponse(t, f.do("POST", path+"/members", fmt.Sprintf(`{"revision":%q,"confirm_storage":true}`, pending.Revision)), 400)
	apiResponse(t, f.do("POST", path+"/members", memberBody("separate", pending.Revision)), 409)
	apiResponse(t, f.do("GET", base+"/"+independent.Id.String(), ""), 200)
	provider.lagging.Store(true)
	apiResponse(t, f.do("POST", path+"/members", attach), 409)
	provider.lagging.Store(false)
	apiResponse(t, f.do("POST", path+"/members", attach), 204)
	current := view()
	if len(current.Members) != 2 || current.Members[1].Name != "a" || current.Revision == pending.Revision {
		t.Fatal("endpoint did not appear on the existing registration")
	}
	a := current.Members[1]
	endpoint := path + "/members/" + a.Id.String()
	apiResponse(t, f.do("DELETE", endpoint+"?revision="+pending.Revision, ""), 409)
	readGroup := func() db.ServerRecord { return storedServer(t, f, b.Id) }
	readAlias := func() db.ServerRecord { return storedServer(t, f, alias.Id) }
	group := readGroup()
	// Label-only changes preserve active work. A separate credential repair
	// can validate even while the other endpoint's credentials are broken.
	apiResponse(t, f.do("PATCH", endpoint, fmt.Sprintf(`{"revision":%q,"name":"First endpoint"}`, current.Revision)), 204)
	renamed := view()
	if renamed.Members[1].Name != "First endpoint" || renamed.Revision == current.Revision || !readGroup().ConfigurationUpdatedAt.Equal(group.ConfigurationUpdatedAt) {
		t.Fatal("endpoint label changed the connection binding or did not persist")
	}
	provider.invalidPeer.Store(true)
	apiResponse(t, f.do("PATCH", endpoint, repairMember(renamed.Revision)), 204)
	provider.invalidPeer.Store(false)
	if routes := readGroup().EligibleEndpoints(); len(routes) != 1 || routes[0].ID != b.Id {
		t.Fatalf("only the unmodified member should be eligible before validation: %v", routes)
	}
	zone := path + "/zones/opaque"
	aliasZone := aliasPath + "/zones/opaque"
	mainCondition := "create." + zoneEditCondition(t, f, zone)
	// A repaired alias is already excluded locally. Loss during its
	// validation still disqualifies the installed peer on the main group.
	aliasEndpoint := aliasPath + "/members/" + alias.Id.String()
	apiResponse(t, f.do("PATCH", aliasEndpoint, repairMember(sharedView(t, f, aliasPath).Revision)), 204)
	pendingAlias := readAlias()
	if pendingAlias.IsRouteEligible(alias.Id) || !readGroup().IsRouteEligible(b.Id) {
		t.Fatal("expected only the credential repair to be awaiting validation")
	}
	if err := f.dependencies.Servers.MarkTransportLoss(f.ctx, pendingAlias, alias.Id); err != nil || readGroup().IsRouteEligible(b.Id) {
		t.Fatalf("loss on excluded alias did not reach its live binding: %v", err)
	}
	testEndpoint := path + "/test?endpoint_id=" + a.Id.String()
	probe := f.do("POST", testEndpoint, "")
	tested := decodeResponse[api.ServerTestResult](t, apiResponse(t, probe, 200))
	if details := routingAudit(t, f, b.Id, probe, "server.test", "succeeded"); details["endpoint_id"] != a.Id.String() || details["status"] != "passed" {
		t.Fatal("endpoint result lost its attribution")
	}
	if tested.Status != "passed" {
		t.Fatalf("member still failed after validation: %s", tested.Status)
	}
	aliasTest := aliasPath + "/test?endpoint_id=" + alias.Id.String()
	apiResponse(t, f.do("POST", aliasTest, ""), 200)
	if !readAlias().IsRouteEligible(alias.Id) {
		t.Fatal("alias failed to recover after the physical binding was compared")
	}
	aliasCondition := "create." + zoneEditCondition(t, f, aliasZone)
	// Loss during validation must also exclude the other registration.
	setStorage := func(target string, confirmed bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		body := fmt.Sprintf(`{"revision":%q,"confirmed":%t}`, sharedView(t, f, target).Revision, confirmed)
		res := f.do("PUT", target+"/storage-confirmation", body)
		apiResponse(t, res, want)
		return res
	}
	provider.catalogLost.Store(true)
	setStorage(path, true, 503)
	provider.catalogLost.Store(false)
	if routes := readGroup(); readAlias().IsRouteEligible(alias.Id) || routes.IsRouteEligible(b.Id) || !routes.IsRouteEligible(a.Id) {
		t.Fatal("membership loss must exclude the failed member and its alias only")
	}
	apiResponse(t, f.do("POST", aliasTest, ""), 200)
	if readAlias().IsRouteEligible(alias.Id) {
		t.Fatal("single-member alias recovered before its peers were compared")
	}
	// A deferred peer must not hide a confirmed loss of the last route.
	provider.deferredPeer.Store(true)
	provider.probeOffline.Store(true)
	busy := f.do("POST", testEndpoint, "")
	provider.probeOffline.Store(false)
	provider.deferredPeer.Store(false)
	apiResponse(t, busy, 503)
	if retry := busy.Header().Get("Retry-After"); retry != "60" {
		t.Fatalf("member test lost the provider retry interval: %q", retry)
	}
	group = readGroup()
	if len(group.EligibleEndpoints()) != 0 || len(server.Routes(group, 0, a.Id)) != 0 {
		t.Fatal("failed route admitted for writes")
	}
	staleProbe := f.dependencies.Servers.ProbeHealth(f.ctx, group, time.Second)
	provider.lagging.Store(true)
	rejectedStorage := setStorage(path, true, 409)
	if disputed := readGroup(); disputed.StorageConfirmed || !disputed.StorageMismatch() {
		t.Fatal("rejected owner validation forgot the installed members' disagreement")
	}
	provider.probeOffline.Store(true)
	apiResponse(t, f.do("POST", testEndpoint, ""), 200)
	provider.probeOffline.Store(false)
	if err := f.dependencies.Servers.PersistHealth(f.ctx, group, staleProbe); err != nil {
		t.Fatal(err)
	}
	blocked := readGroup()
	if blocked.StorageConfirmed || len(server.Routes(blocked, 0, b.Id)) != 0 || len(blocked.EligibleEndpoints()) != 0 {
		t.Fatal("joint recovery or a stale result elected a writer from conflicting catalogs")
	}
	setStorage(path, true, 409)
	setStorage(aliasPath, true, 409)
	apiResponse(t, f.do("PUT", aliasZone+"/rrsets", sharedRRset, aliasCondition), 503)
	apiResponse(t, f.do("PUT", zone+"/rrsets", sharedRRset, mainCondition), 503)
	if readAlias().StorageConfirmed || provider.writesByMember[1].Load() != 0 {
		t.Fatal("suspended alias bypassed a disputed storage binding")
	}
	provider.lagging.Store(false)
	peerTest := path + "/test?endpoint_id=" + b.Id.String()
	apiResponse(t, f.do("POST", peerTest, ""), 200)
	if readGroup().StorageConfirmed {
		t.Fatal("connectivity test cleared storage conflict")
	}
	confirmed := setStorage(path, true, 204)
	for status, res := range map[string]*httptest.ResponseRecorder{"failed": rejectedStorage, "succeeded": confirmed} {
		fields := routingAudit(t, f, b.Id, res, "server.update", status)
		if fields["operation"] != "setStorageConfirmation" || fields["storage_confirmed"] != "true" {
			t.Fatalf("missing confirmation direction on %s audit", status)
		}
	}
	current = view()
	if !current.StorageConfirmed || len(readGroup().EligibleEndpoints()) != 2 {
		t.Fatal("missing verified routes after owner recovery")
	}
	// Persisted passes alone cannot authorize either side after restart.
	shared, err := f.pool.ActiveSharedServers(f.ctx)
	if err != nil || len(shared) != 1 {
		t.Fatalf("active shared servers: %d %v", len(shared), err)
	}
	provider.lagging.Store(true)
	// A concurrent rename supersedes the first conditional save but must
	// not preserve the old pass in place of a startup comparison.
	renaming := readGroup()
	renaming.Name, renaming.UpdatedAt = "Renamed", time.Now().UTC()
	if _, err := f.pool.UpdateServerName(f.ctx, renaming); err != nil {
		t.Fatal(err)
	}
	if err := f.dependencies.Servers.RevalidateRoutes(f.ctx, shared, time.Second); err != nil {
		t.Fatal(err)
	}
	if len(readGroup().EligibleEndpoints()) != 0 {
		t.Fatal("restart admitted mismatched routes")
	}
	provider.lagging.Store(false)
	setStorage(path, true, 204)
	setStorage(aliasPath, true, 204)
	if !readAlias().IsRouteEligible(alias.Id) {
		t.Fatal("alias could not recover after the disputed endpoint was verified")
	}
	// Withdrawal is reversible, but a failed comparison during recovery
	// must also block confirmation through a single endpoint.
	setStorage(path, false, 204)
	setStorage(aliasPath, true, 409)
	provider.lagging.Store(true)
	setStorage(path, true, 409)
	if !readGroup().StorageMismatch() {
		t.Fatal("disagreement after manual withdrawal was forgotten")
	}
	setStorage(aliasPath, true, 409)
	if readAlias().StorageConfirmed {
		t.Fatal("alias bypassed a failed comparison after withdrawal")
	}
	provider.lagging.Store(false)
	setStorage(path, true, 204)
	setStorage(aliasPath, true, 204)
	// A live comparison can discover disagreement without a preceding
	// outage. Neither previously passing endpoint can settle that dispute.
	if len(readGroup().EligibleEndpoints()) != 2 {
		t.Fatal("expected both endpoints active before comparison")
	}
	provider.lagging.Store(true)
	setStorage(path, true, 409)
	if disputed := readGroup(); disputed.StorageConfirmed || !disputed.StorageMismatch() ||
		len(disputed.EligibleEndpoints()) != 0 || readAlias().IsRouteEligible(alias.Id) {
		t.Fatal("rejected comparison left conflicting active endpoints or their alias eligible")
	}
	provider.lagging.Store(false)
	setStorage(path, true, 204)
	version := zoneEditCondition(t, f, zone)
	before := provider.reads[1].Load()
	provider.offline.Store(true)
	saved := f.do("PUT", zone+"/rrsets", sharedRRset, "create."+version)
	apiResponse(t, saved, 200)
	if provider.reads[1].Load() == before || provider.writesByMember[0].Load() != 1 || provider.writesByMember[1].Load() != 0 {
		t.Fatal("failed preflight did not move to the other member")
	}
	if readGroup().IsRouteEligible(b.Id) {
		t.Fatal("lost preflight route was not excluded")
	}
	if routingAudit(t, f, b.Id, saved, "rrset.replace", "succeeded")["endpoint_id"] != a.Id.String() {
		t.Fatal("missing selected endpoint on audit")
	}

	// The failed preflight left a trusted survivor. Only exclude the mismatched return.
	provider.offline.Store(false)
	provider.lagging.Store(true)
	setStorage(path, true, 409)
	if surviving := readGroup(); !surviving.IsRouteEligible(a.Id) || surviving.IsRouteEligible(b.Id) || !surviving.StorageMismatch() {
		t.Fatal("rejected comparison lost the trusted survivor or admitted the disputed peer")
	}
	provider.lagging.Store(false)
	apiResponse(t, f.do("POST", peerTest, ""), 200)
	current = view()
	provider.loseReply.Store(true)
	send := func(want int) {
		apiResponse(t, f.do("PUT", zone+"/rrsets", strings.Replace(sharedRRset, "www.", "other.", 1), "create."+version), want)
	}
	send(502)
	if len(readGroup().EligibleEndpoints()) != 1 {
		t.Fatal("lost response did not exclude its route")
	}
	send(503)
	apiResponse(t, f.do("DELETE", endpoint+"?revision="+current.Revision, ""), 409)
	expireDispatch(t, f, b.Id)
	provider.probeFail.Store(true)
	apiResponse(t, f.do("POST", testEndpoint, ""), 200)
	action := zone + "/actions/notify"
	apiResponse(t, f.do("POST", action, "", version), 400)
	rejected := f.do("POST", action+"?endpoint_id="+uuid.NewString(), "", version)
	apiResponse(t, rejected, 400)
	var code string
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT error_code FROM audit_events WHERE request_id=$1 AND status='failed'", rejected.Header().Get(httpserver.RequestIDHeader)).Scan(&code); err != nil || code != "invalid_request" {
		t.Fatalf("audit code for invalid endpoint = %q, %v", code, err)
	}
	apiResponse(t, f.do("POST", action+"?endpoint_id="+a.Id.String(), "", version), 503)
	apiResponse(t, f.do("DELETE", endpoint+"?revision="+current.Revision, ""), 204)
	stored := readGroup()
	if len(stored.Members) != 1 || stored.Members[0].ID != b.Id {
		t.Fatal("removed the wrong member")
	}
	if stored.LastTestStatus == nil || *stored.LastTestStatus != "failed" {
		t.Fatal("registration with no eligible endpoint reported healthy")
	}
	provider.probeFail.Store(false)
	apiResponse(t, f.do("POST", peerTest, ""), 200)
	apiResponse(t, f.do("GET", zone, ""), 200)
	// Old bindings cannot be reused until compared against a live peer.
	candidate := registrationBody("new a", "https://a.test", rand.Text())
	apiResponse(t, f.do("POST", base, candidate), 409)
	direct := strings.Replace(candidate, `{`, fmt.Sprintf(`{"revision":%q,"confirm_storage":true,`, view().Revision), 1)
	provider.lagging.Store(true)
	apiResponse(t, f.do("POST", path+"/members", direct), 409)
	if !readGroup().IsRouteEligible(b.Id) {
		t.Fatal("candidate disagreement disqualified the installed endpoint")
	}
	provider.lagging.Store(false)
	apiResponse(t, f.do("POST", path+"/members", direct), 204)
	attached := view()
	if len(attached.Members) != 2 || attached.Members[1].Name != "new a" || attached.Members[1].Id == a.Id {
		t.Fatal("direct addition did not create an independent validated endpoint")
	}
	if provider.writesByMember[0].Load()+provider.writesByMember[1].Load() != 2 {
		t.Fatal("write replayed or sent on the failed route")
	}
}
