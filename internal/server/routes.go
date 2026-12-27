package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/requestcontext"
)

type Member struct {
	ID                           uuid.UUID
	Name                         string
	Settings                     map[string]string
	ConfiguredFields             []string
	LastTestStatus, LastTestCode *string
	LastTestedAt                 *time.Time
}

// TransportFailure permits another attempt only at a safe read boundary.
// A provider response (including a rate limit) is authoritative.
func TransportFailure(err error) bool {
	if !errors.Is(err, connector.ErrUnavailable) && !errors.Is(err, connector.ErrTimeout) {
		return false
	}
	var failure *connector.Error
	if !errors.As(err, &failure) {
		return true
	}
	return failure.StatusCode == 0 && (failure.Code == "unavailable" || failure.Code == "timeout" || failure.Code == "read_failed")
}

// Routes rotates eligible endpoints. A machine action or continuation
// belongs to exactly one endpoint, even if a different peer is healthy.
func Routes(record db.ServerRecord, turn uint64, pin uuid.UUID) []db.ServerEndpoint {
	routes := record.EligibleEndpoints()
	if pin != uuid.Nil {
		for i, m := range routes {
			if m.ID == pin {
				return routes[i : i+1]
			}
		}
		return nil
	}
	if len(routes) < 2 {
		return routes
	}
	i := turn % uint64(len(routes))
	return slices.Concat(routes[i:], routes[:i])
}

func readMember[T any](ctx context.Context, s *Service, record db.ServerRecord, pin uuid.UUID, read func(uuid.UUID, connector.Client) (T, error)) (T, error) {
	var zero T
	err := connector.ErrUnavailable
	if pin != uuid.Nil {
		err = ErrServerChanged
	}
	var turn uint64
	if pin == uuid.Nil && len(record.Members) > 0 {
		turn = atomic.AddUint64(&s.rotation, 1) - 1
	}
	for _, m := range Routes(record, turn, pin) {
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		var result T
		var client connector.Client
		client, err = s.connect(record.ProviderID, m)
		if err == nil {
			result, err = read(m.ID, client)
		}
		if !TransportFailure(err) || ctx.Err() != nil {
			if len(record.Members) > 0 && (err == nil || errors.Is(err, connector.ErrNotFound)) {
				current, check := s.store.ServerByID(ctx, record.ID)
				if check != nil {
					return zero, check
				}
				if !current.ConfigurationUpdatedAt.Equal(record.ConfigurationUpdatedAt) || !readFrom(record, m.ID).routeCurrent(current) {
					return zero, ErrServerChanged
				}
			}
			return result, err
		}
		if lost := s.MarkTransportLoss(ctx, record, m.ID); lost != nil {
			return zero, lost
		}
		if pin != uuid.Nil {
			return zero, ErrServerChanged
		}
	}
	return zero, err
}

type pageRead struct {
	ZonePage
	readRoute
}

func (s *Service) routedPage(ctx context.Context, r read, record db.ServerRecord, scope readScope) (pageRead, error) {
	input := *r.Page
	sign := func(id uuid.UUID, cursor string) (string, error) {
		return s.revision("zones-cursor", r.Scope, r.Configuration, input.Limit, id, cursor)
	}
	read := func(endpoint uuid.UUID, client connector.Client) (pageRead, error) {
		items, err := scope.listZones(ctx, client, r.Parent.ID, input)
		page := pageRead{ZonePage: items, readRoute: readFrom(record, endpoint)}
		if err != nil || page.NextCursor == "" {
			return page, err
		}
		mac, err := sign(endpoint, page.NextCursor)
		page.NextCursor = endpoint.String() + "." + mac + "." + page.NextCursor
		if len(page.NextCursor) > maxZoneCursorLength {
			return pageRead{}, connector.ErrMalformed
		}
		return page, err
	}
	var pin uuid.UUID
	if input.Cursor != "" {
		raw, rest, _ := strings.Cut(input.Cursor, ".")
		mac, cursor, ok := strings.Cut(rest, ".")
		id, err := uuid.Parse(raw)
		if !ok || err != nil || id == uuid.Nil || cursor == "" {
			return pageRead{}, ErrServerInput
		}
		expected, err := sign(id, cursor)
		if err != nil || mac != expected {
			return pageRead{}, ErrServerChanged
		}
		pin, input.Cursor = id, cursor
	}
	return readMember(ctx, s, record, pin, read)
}

func (s *Service) flushRegistration(ctx context.Context, id uuid.UUID, revision int64) (db.ServerRecord, error) {
	r, err := s.store.ServerByID(ctx, id)
	if err != nil {
		return r, err
	}
	if len(r.Members) < 2 || r.ConfigurationUpdatedAt.UnixMicro() != revision {
		return r, ErrServerChanged
	}
	return r, nil
}

func (s *Service) FlushMembers(ctx context.Context, id uuid.UUID, revision int64) ([]uuid.UUID, error) {
	r, err := s.flushRegistration(ctx, id, revision)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, len(r.Members))
	for i, m := range r.Members {
		ids[i] = m.ID
	}
	return ids, nil
}

func (s *Service) FlushMember(ctx context.Context, id, member uuid.UUID, revision int64, apex string) error {
	lookup := func(ctx context.Context) (db.ServerRecord, db.ServerEndpoint, error) {
		r, err := s.flushRegistration(ctx, id, revision)
		if err != nil {
			return r, db.ServerEndpoint{}, err
		}
		// A best-effort purge also targets a temporarily offline endpoint.
		// Never send it to an endpoint known to use another store.
		for _, m := range r.Members {
			if m.ID == member && r.StorageConfirmed && !m.InvalidBinding && dereferenceString(m.LastTestCode) != "storage_mismatch" {
				return r, m, nil
			}
		}
		return r, db.ServerEndpoint{}, ErrServerChanged
	}
	registration, selected, err := lookup(ctx)
	if err != nil {
		return err
	}
	client, err := s.connect(registration.ProviderID, selected)
	if err != nil {
		return err
	}
	purger, ok := client.(connector.ZoneCacheInvalidator)
	if !ok || apex == "" {
		return connector.ErrUnsupported
	}
	ctx = requestcontext.WithCacheAdmission(ctx, func(ctx context.Context) error {
		_, current, err := lookup(ctx)
		if err != nil {
			return err
		}
		if current.TargetKey != selected.TargetKey {
			return ErrServerChanged
		}
		return ctx.Err()
	})
	err = purger.InvalidateZoneCache(ctx, apex)
	if ctx.Err() == nil && TransportFailure(err) {
		if lost := s.MarkTransportLoss(ctx, registration, member); lost != nil {
			return lost
		}
	}
	return err
}

// MarkTransportLoss runs inside the caller's existing lock if any. A second
// loss racing this one must not bring the first endpoint back into service.
func (s *Service) MarkTransportLoss(ctx context.Context, original db.ServerRecord, id uuid.UUID) error {
	if len(original.Members) == 0 {
		return nil
	}
	for {
		current, err := s.store.ServerByID(ctx, original.ID)
		if err != nil {
			return err
		}
		if !current.ConfigurationUpdatedAt.Equal(original.ConfigurationUpdatedAt) {
			return ErrServerChanged
		}
		index := memberIndex(current, id)
		if index < 0 || current.Members[index].InvalidBinding {
			return nil
		}
		now := time.Now().UTC()
		expected := db.ServerDiagnosticsRevision{UpdatedAt: current.UpdatedAt, ConfigurationUpdatedAt: current.ConfigurationUpdatedAt, LastTestedAt: current.LastTestedAt, MatchLastTestedAt: true}
		m := &current.Members[index]
		expected.LostEndpoints = []string{m.TargetKey}
		current.LastTestedAt = &now
		if current.IsRouteEligible(id) {
			m.RouteRevision++
			m.LastTestStatus, m.LastTestCode, m.LastTestedAt = stringPointer("failed"), stringPointer("unavailable"), &now
			status, code := aggregateHealth(current, nil)
			current.LastTestStatus, current.LastTestCode = &status, code
			if status == "failed" && current.StorageMismatch() {
				current.StorageConfirmed = false
				current.LastTestCode = stringPointer("storage_mismatch")
				expected.WithdrawStorage = true
			}
		} else {
			// Keep the local exclusion reason, but the same physical
			// endpoint may still be active on another registration.
			expected.UnchangedHealth = true
		}
		if _, err = s.store.UpdateServerDiagnostics(ctx, current, expected); !errors.Is(err, ErrServerChanged) {
			return err
		}
	}
}
