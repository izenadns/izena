package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dns"
)

type budgetAction struct {
	connector.ZoneMutator
	delay  time.Duration
	writes int
}

func (*budgetAction) GetZoneMetadata(context.Context, string) (connector.ZoneMetadata, error) {
	return connector.ZoneMetadata{ID: "example.org.", Name: "example.org.", Kind: "hosted", Actions: []connector.ZoneAction{connector.ActionRectify}}, nil
}

func (m *budgetAction) RectifyZone(ctx context.Context, _ string) error {
	m.writes++
	select {
	case <-time.After(m.delay):
		return nil
	case <-ctx.Done():
		return &connector.Error{Kind: connector.ErrTimeout, Cause: ctx.Err()}
	}
}

type budgetServerProvider struct {
	actionHandlerServerProvider
	mutator connector.ZoneMutator
}

func (p budgetServerProvider) ClientForZoneMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneMutator, error) {
	return p.mutator, nil
}

type budgetAuditStore struct {
	auditHTTPStore
	delay time.Duration
}

func (s *budgetAuditStore) FinalizeAuditEvent(ctx context.Context, id uuid.UUID, finalization db.AuditEventFinalization) (db.AuditEventRecord, error) {
	select {
	case <-time.After(s.delay):
		return s.auditHTTPStore.FinalizeAuditEvent(ctx, id, finalization)
	case <-ctx.Done():
		return db.AuditEventRecord{}, ctx.Err()
	}
}

func TestHTTPRequestBudgetIncludesActionAndAudit(t *testing.T) {
	for _, test := range []struct {
		name                                                       string
		writeTimeout, actionTimeout, authentication, action, audit time.Duration
		wantStatus                                                 int
		wantElapsed                                                time.Duration
		wantAudit                                                  audit.Status
	}{
		{name: "slow action consumes remaining request time", writeTimeout: time.Minute, actionTimeout: 2 * time.Minute, authentication: 2 * time.Second, action: 58900 * time.Millisecond, audit: 1500 * time.Millisecond, wantStatus: 504, wantElapsed: 51500 * time.Millisecond, wantAudit: audit.StatusFailed},
		{name: "completed action leaves room for audit", writeTimeout: time.Minute, actionTimeout: time.Minute, authentication: 2 * time.Second, action: 47900 * time.Millisecond, audit: 1500 * time.Millisecond, wantStatus: 200, wantElapsed: 51400 * time.Millisecond, wantAudit: audit.StatusSucceeded},
		{name: "configured action cap remains tighter", writeTimeout: time.Minute, actionTimeout: 10 * time.Second, authentication: 2 * time.Second, action: time.Minute, audit: 1500 * time.Millisecond, wantStatus: 504, wantElapsed: 13500 * time.Millisecond, wantAudit: audit.StatusFailed},
		{name: "short write timeout reserves finalization", writeTimeout: 5 * time.Second, actionTimeout: time.Minute, action: 1900 * time.Millisecond, audit: 3 * time.Second, wantStatus: 200, wantElapsed: 3900 * time.Millisecond, wantAudit: audit.StatusStarted},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := &budgetAuditStore{delay: test.audit}
				writer, err := audit.NewWriter(store)
				if err != nil {
					t.Fatal(err)
				}
				mutator := &budgetAction{delay: test.action}
				provider := budgetServerProvider{mutator: mutator}
				service, err := dns.NewService(provider, dns.Options{Authorizer: provider, ActionTimeout: test.actionTimeout, Audit: writer, Locker: provider, ZoneGrantCleaner: provider})
				if err != nil {
					t.Fatal(err)
				}
				bearer := deadlineBearer{authenticate: func(*http.Request) (authz.Principal, error) {
					time.Sleep(test.authentication)
					return authz.User(uuid.NewString()), nil
				}}
				server := newHTTPServer(&config.Config{HTTP: config.HTTPConfig{WriteTimeout: test.writeTimeout}}, context.Background(), httpDependencies{Bearer: bearer, Zones: service})
				path := "/api/v1/environments/" + uuid.NewString() + "/servers/" + uuid.NewString() + "/zones/example.org./actions/rectify"
				request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, nil)
				request.Header.Set("Authorization", "Bearer "+uuid.NewString())
				response := httptest.NewRecorder()
				started := time.Now()
				server.Handler.ServeHTTP(response, request)
				if response.Code != test.wantStatus || time.Since(started) != test.wantElapsed {
					t.Fatalf("response = %d after %v; want %d after %v", response.Code, time.Since(started), test.wantStatus, test.wantElapsed)
				}
				if time.Since(started) >= test.writeTimeout || mutator.writes != 1 || len(store.events) != 1 || store.events[0].Status != string(test.wantAudit) {
					t.Fatalf("response/audit boundary: elapsed=%v writes=%d events=%+v", time.Since(started), mutator.writes, store.events)
				}
			})
		})
	}
}
