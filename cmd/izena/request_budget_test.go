package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/requestcontext"
)

type budgetEnvironment struct {
	environmentService
	delay  time.Duration
	writes int
}

func (s *budgetEnvironment) Create(ctx context.Context, _ authz.Principal, name string) (environment.Environment, error) {
	s.writes++
	select {
	case <-time.After(s.delay):
		return environment.Environment{ID: uuid.New(), Name: name}, nil
	case <-ctx.Done():
		return environment.Environment{}, ctx.Err()
	}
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

func TestStandaloneAuditRecordsFailureAfterWorkDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &budgetAuditStore{delay: time.Second}
		writer, err := audit.NewWriter(store)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		ctx, cancel := requestcontext.WithDeadline(t.Context(), now.Add(3*time.Second), now.Add(time.Second))
		defer cancel()
		calls := 0
		next := func(work context.Context, _ http.ResponseWriter, _ *http.Request, _ any) (any, error) {
			calls++
			<-work.Done()
			return nil, work.Err()
		}
		_, err = strictAuditStandalone(writer, next, ctx, httptest.NewRecorder(), nil, nil, audit.Input{
			Actor: authz.User(uuid.New()), Action: audit.ActionEnvironmentCreate, ResourceType: "environment", RequestID: uuid.NewString(),
		})
		if !errors.Is(err, context.DeadlineExceeded) || calls != 1 {
			t.Fatalf("operation returned %v after %d calls, want one deadline failure", err, calls)
		}
		if len(store.events) != 1 || store.events[0].Status != string(audit.StatusFailed) || store.events[0].CompletedAt == nil {
			t.Fatalf("expected one completed failed event, got %+v", store.events)
		}
	})
}

type requestBudgetCase struct {
	name                                        string
	writeTimeout, authentication, action, audit time.Duration
	wantStatus                                  int
	wantElapsed                                 time.Duration
	wantAudit                                   audit.Status
}

func requestBudgetCases(success, timeout int) []requestBudgetCase {
	return []requestBudgetCase{
		{name: "slow action consumes remaining request time", writeTimeout: time.Minute, authentication: 2 * time.Second, action: 58900 * time.Millisecond, audit: 1500 * time.Millisecond, wantStatus: timeout, wantElapsed: 51500 * time.Millisecond, wantAudit: audit.StatusFailed},
		{name: "completed action leaves room for audit", writeTimeout: time.Minute, authentication: 2 * time.Second, action: 47900 * time.Millisecond, audit: 1500 * time.Millisecond, wantStatus: success, wantElapsed: 51400 * time.Millisecond, wantAudit: audit.StatusSucceeded},
		{name: "short write timeout reserves finalization", writeTimeout: 5 * time.Second, action: 1900 * time.Millisecond, audit: 3 * time.Second, wantStatus: success, wantElapsed: 3900 * time.Millisecond, wantAudit: audit.StatusStarted},
	}
}

func (test requestBudgetCase) check(t *testing.T, deps httpDependencies, request *http.Request, writes *int, store *budgetAuditStore) {
	t.Helper()
	deps.Bearer = deadlineBearer{authenticate: func(*http.Request) (authz.Principal, error) {
		time.Sleep(test.authentication)
		return authz.User(uuid.New()), nil
	}}
	server := newHTTPServer(&config.Config{HTTP: config.HTTPConfig{WriteTimeout: test.writeTimeout}}, t.Context(), deps)
	request.Header.Set("Authorization", "Bearer "+uuid.NewString())
	response := httptest.NewRecorder()
	started := time.Now()
	server.Handler.ServeHTTP(response, request)
	elapsed := time.Since(started)
	if response.Code != test.wantStatus || elapsed != test.wantElapsed {
		t.Fatalf("response = %d after %v; want %d after %v", response.Code, elapsed, test.wantStatus, test.wantElapsed)
	}
	if elapsed >= test.writeTimeout || *writes != 1 || len(store.events) != 1 || store.events[0].Status != string(test.wantAudit) {
		t.Fatalf("response/audit boundary: elapsed=%v writes=%d events=%+v", elapsed, *writes, store.events)
	}
}

func TestHTTPRequestBudgetIncludesActionAndAudit(t *testing.T) {
	for _, test := range requestBudgetCases(http.StatusCreated, http.StatusServiceUnavailable) {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := &budgetAuditStore{delay: test.audit}
				audits, _ := testHTTPAudits(t, store, true)
				mutator := &budgetEnvironment{delay: test.action}
				request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/environments", strings.NewReader(`{"name":"Example"}`))
				request.Header.Set("Content-Type", "application/json")
				test.check(t, httpDependencies{Audits: audits, Environments: mutator}, request, &mutator.writes, store)
			})
		})
	}
}
