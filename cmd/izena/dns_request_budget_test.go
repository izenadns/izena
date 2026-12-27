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

func TestDNSActionDeadlineAndAudit(t *testing.T) {
	run := func(test requestBudgetCase, actionTimeout time.Duration) {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := &budgetAuditStore{delay: test.audit}
				writer, err := audit.NewWriter(store)
				if err != nil {
					t.Fatal(err)
				}
				mutator := &budgetAction{delay: test.action}
				provider := actionHandlerServerProvider{mutator: mutator}
				service, err := dns.NewService(provider, dns.Options{Dispatches: testDispatches{}, ActionTimeout: actionTimeout, Audit: writer, ZoneGrantCleaner: provider})
				if err != nil {
					t.Fatal(err)
				}
				path := "/api/v1/environments/" + uuid.NewString() + "/servers/" + uuid.NewString() + "/zones/example.org./actions/rectify"
				request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, nil)
				request.Header.Set("Izena-Expected-Version", testZoneContext)
				test.check(t, httpDependencies{resourceHandlers: resourceHandlers{Zones: service}}, request, &mutator.writes, store)
			})
		})
	}

	for _, test := range requestBudgetCases(http.StatusOK, http.StatusGatewayTimeout) {
		run(test, 2*time.Minute)
	}
	run(requestBudgetCase{
		name: "configured action cap remains tighter", writeTimeout: time.Minute,
		authentication: 2 * time.Second, action: time.Minute, audit: 1500 * time.Millisecond,
		wantStatus: http.StatusGatewayTimeout, wantElapsed: 13500 * time.Millisecond, wantAudit: audit.StatusFailed,
	}, 10*time.Second)
}
