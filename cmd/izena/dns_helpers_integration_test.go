//go:build integration

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/izenadns/izena-connector-interface/connector"

	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
)

// Interrupt a request immediately after a real authorization check.
type fixtureDNSAccess struct {
	resourceAccess
	after func(context.Context) error
}

func (a *fixtureDNSAccess) WithResourceAccess(ctx context.Context, actor authz.Principal, check func(context.Context) error) error {
	if err := a.resourceAccess.WithResourceAccess(ctx, actor, check); err != nil {
		return err
	}
	if a.after != nil {
		return a.after(ctx)
	}
	return nil
}

type dnsHTTPFixture struct {
	*environmentHTTPFixture
	dnsAccess     *fixtureDNSAccess
	zoneOptions   dns.Options
	workKey       secrets.MasterKey
	reports       *census.Reports
	serverService *server.Service
}

func newDNSHTTPFixture(t *testing.T, providers ...connector.Provider) *dnsHTTPFixture {
	t.Helper()
	env := newEnvironmentHTTPFixture(t, dbtest.Open(t, db.TestDatabaseURL(t), 4))
	pool := env.pool
	authorization := env.authorization
	requestAuthorizer, sessions := env.dependencies.Authorizer, env.dependencies.Sessions
	mutationLocker := browserMutationLocker{locker: pool, sessions: sessions}
	masterKey, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatalf("secrets.NewMasterKey() error = %v", err)
	}
	registry, err := server.NewRegistry(providers...)
	if err != nil {
		t.Fatal(err)
	}
	// All fixture replicas need the same work key without bootstrapping
	// the shared database used by the installation tests.
	workKey, err := secrets.NewMasterKey(bytes.Repeat([]byte{1}, secrets.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	reports := census.NewReports(pool, workKey)
	dnsAccess := &fixtureDNSAccess{resourceAccess: resourceAccess{mutationLocker, pool}}
	serverService, err := server.NewService(pool, requestAuthorizer, authorization, dnsAccess, masterKey, workKey, registry, reports)
	if err != nil {
		t.Fatalf("server.NewService() error = %v", err)
	}
	zoneOptions := dns.Options{EditKey: masterKey, WorkKey: workKey,
		Dispatches:       pool,
		Audit:            env.dependencies.Audits.Writer(),
		ZoneGrantCleaner: authorization,
	}
	directory, err := census.NewDirectoryService(reports, pool, censusAccess{requestAuthorizer, sessions}, authorization.ListEnvironmentPaths, mutationLocker)
	if err != nil {
		t.Fatal(err)
	}
	f := &dnsHTTPFixture{environmentHTTPFixture: env, dnsAccess: dnsAccess, zoneOptions: zoneOptions, workKey: workKey, reports: reports, serverService: serverService}
	f.dependencies.Servers = serverService
	f.dependencies.Directory = directory
	f.setupAccess(t, serverService, reports, directory.Service)
	f.serve(t)
	return f
}

func (f *dnsHTTPFixture) doAs(principal authz.Principal, method, path, body string, version ...string) *httptest.ResponseRecorder {
	headers := make(http.Header)
	if len(version) != 0 {
		headers.Set("Izena-Expected-Version", version[0])
	}
	return f.send(principal, method, path, body, headers)
}
func (f *dnsHTTPFixture) do(method, path, body string, version ...string) *httptest.ResponseRecorder {
	return f.doAs(f.adminPrincipal, method, path, body, version...)
}

func (f *dnsHTTPFixture) cachedZone(actor authz.Principal, path string) *httptest.ResponseRecorder {
	return f.send(actor, http.MethodGet, path, "", http.Header{"Izena-Allow-Cached": {"true"}})
}
func (f *dnsHTTPFixture) serve(t *testing.T) {
	t.Helper()
	var err error
	f.dependencies.Zones, err = dns.NewService(f.serverService, f.zoneOptions)
	if err != nil {
		t.Fatal(err)
	}

	f.environmentHTTPFixture.serve()
}
