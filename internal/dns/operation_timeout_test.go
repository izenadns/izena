package dns

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

type deadlineRRsetMutator struct{ *fakeZoneMutator }

func (deadlineRRsetMutator) DeleteRRset(ctx context.Context, _, _, _ string) error {
	<-ctx.Done()
	return &connector.Error{Kind: connector.ErrTimeout, Cause: ctx.Err()}
}

func TestRRsetDeletionHonorsActionTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service, err := newTestService(fakeServerReader{mutator: deadlineRRsetMutator{testZoneMutator()}}, Options{ActionTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		err = service.DeleteRRset(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", "www.example.org.", "A", setVersion(t, testSet()))
		if !errors.Is(err, ErrZoneTimeout) || time.Since(started) != time.Second {
			t.Fatalf("RRset deletion = %v after %v; want action deadline", err, time.Since(started))
		}
	})
}

func TestMutationReadbackSharesOverallOperationTimeout(t *testing.T) {
	for _, test := range []struct {
		name       string
		kind       string
		wantWrites int
		invoke     func(*Service) error
	}{
		{
			name: "replace rrset", wantWrites: 1,
			invoke: func(service *Service) error {
				_, err := service.ReplaceRRset(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", setVersion(t, testSet()), RRsetReplaceInput{
					Name: "www.example.org.", Type: "A", TTL: 300, Records: []Record{{Content: "192.0.2.1"}},
				})
				return err
			},
		},
		{
			name: "update zone", kind: "primary", wantWrites: 1,
			invoke: func(service *Service) error {
				kind := "primary"
				_, err := service.UpdateZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", ZoneUpdateInput{Kind: kind})
				return err
			},
		},
		{
			name: "secondary no-op", kind: "secondary",
			invoke: func(service *Service) error {
				kind := "secondary"
				_, err := service.UpdateZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", ZoneUpdateInput{Kind: kind})
				return err
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := &auditMemoryStore{}
				writer, err := audit.NewWriter(store)
				if err != nil {
					t.Fatal(err)
				}
				mutator := &twoRequestMutator{fakeZoneMutator: &fakeZoneMutator{}, kind: test.kind}
				const timeout = 10 * time.Second
				service, err := newTestService(fakeServerReader{mutator: mutator}, Options{ActionTimeout: timeout, Audit: writer})
				if err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				err = test.invoke(service)
				if !errors.Is(err, ErrZoneTimeout) || errors.Is(err, ErrZoneMutationUncertain) != (test.wantWrites > 0) {
					t.Fatalf("operation error = %v, want timeout with mutation uncertainty %t", err, test.wantWrites > 0)
				}
				if elapsed := time.Since(started); elapsed != timeout {
					t.Fatalf("operation took %v, want the shared %v budget", elapsed, timeout)
				}
				if len(mutator.deadlines) != 2 || mutator.writes != test.wantWrites {
					t.Fatalf("requests = %d, writes = %d; want two requests and %d writes", len(mutator.deadlines), mutator.writes, test.wantWrites)
				}
				for _, deadline := range mutator.deadlines {
					if !deadline.Equal(started.Add(timeout)) {
						t.Fatalf("request deadline = %v, want one deadline for both requests", deadline)
					}
				}
				code := "dns_provider_timeout"
				if test.wantWrites > 0 {
					code = "dns_provider_outcome_unknown"
				}
				if len(store.events) != 1 || store.events[0].Status != string(audit.StatusFailed) || store.events[0].CompletedAt == nil || store.events[0].ErrorCode == nil || *store.events[0].ErrorCode != code {
					t.Fatalf("expired operation did not finalize its failed audit event: %+v", store.events)
				}
			})
		})
	}
}

// Each request takes less than the operation budget, but their sum exceeds it.
// synctest controls the clock so the deadline regression requires no real wait.
type twoRequestMutator struct {
	*fakeZoneMutator
	kind      string
	writes    int
	deadlines []time.Time
}

func (m *twoRequestMutator) request(ctx context.Context) error {
	deadline, _ := ctx.Deadline()
	m.deadlines = append(m.deadlines, deadline)
	select {
	case <-time.After(6 * time.Second):
		return nil
	case <-ctx.Done():
		return &connector.Error{Kind: connector.ErrTimeout, Cause: ctx.Err()}
	}
}

func (m *twoRequestMutator) ReplaceRRset(ctx context.Context, _ string, _ connector.RRsetReplaceInput) error {
	m.writes++
	return m.request(ctx)
}

func (m *twoRequestMutator) UpdateZone(ctx context.Context, _ string, input connector.ZoneUpdateInput) (connector.ZoneUpdateResult, error) {
	if input.Kind == "secondary" {
		previous, err := m.GetZoneMetadata(ctx, "")
		return connector.ZoneUpdateResult{Previous: &previous}, err
	}
	m.writes++
	return connector.ZoneUpdateResult{Attempted: true}, m.request(ctx)
}

func (m *twoRequestMutator) GetZoneMetadata(ctx context.Context, _ string) (connector.ZoneMetadata, error) {
	return connector.ZoneMetadata{Kind: m.kind, DeleteZone: true}, m.request(ctx)
}

func (m *twoRequestMutator) GetZone(ctx context.Context, _ string) (connector.Zone, error) {
	return connector.Zone{Kind: m.kind}, m.request(ctx)
}

func (m *twoRequestMutator) GetRRset(ctx context.Context, _, _, _ string) (connector.RRset, error) {
	if m.writes == 0 {
		return testSet(), nil
	}
	return connector.RRset{}, m.request(ctx)
}
