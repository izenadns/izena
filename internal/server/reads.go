package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/requestcontext"
)

// Only provider calls consume a slot. Shared-cache waiters do not occupy
// one, and admission always precedes taking a database lock.
type providerSlots struct {
	reads, writes chan struct{}
}

func MutationSlots(capacity int) int { return max(1, min(2, capacity)) }

func (s *Service) acquire(ctx context.Context, slots chan struct{}) (func(), error) {
	if slots == nil {
		return nil, ErrInvalidServer
	}
	select {
	case s.pending <- struct{}{}:
	default:
		return nil, errors.New("local provider capacity exhausted")
	}
	select {
	case slots <- struct{}{}:
		return func() { <-slots; <-s.pending }, nil
	case <-ctx.Done():
		<-s.pending
		return nil, ctx.Err()
	}
}

type readRoute struct {
	EndpointID    uuid.UUID `json:",omitzero"`
	RouteRevision uint64    `json:",omitempty"`
}

func readFrom(row db.ServerRecord, id uuid.UUID) readRoute {
	if len(row.Members) == 0 {
		return readRoute{}
	}
	revision, _ := row.EligibleRouteRevision(id)
	return readRoute{id, revision}
}

func (route readRoute) routeCurrent(row db.ServerRecord) bool {
	if route.EndpointID == uuid.Nil {
		return len(row.Members) == 0
	}
	revision, ok := row.EligibleRouteRevision(route.EndpointID)
	return ok && revision == route.RouteRevision
}

type read struct {
	authz.Resource
	Actor           authz.Principal
	Page            *connector.PageInput
	includeRole     bool
	Provider, Scope string
	Configuration   int64
}

func zoneRequest(actor authz.Principal, env, server uuid.UUID, id string) read {
	return read{Actor: actor, Resource: authz.Item(env, authz.ResourceTarget{Parent: db.ServerParent(server), ItemID: id})}
}

// Recheck the exact permission needed for this read at submission, execution
// and delivery. A different connection or a narrower zone list invalidates it.
func (s *Service) readAccess(ctx context.Context, r *read) (db.ServerRecord, readScope, error) {
	var row db.ServerRecord
	var scope readScope
	var err error
	a, env, id := r.Actor, r.EnvironmentID, r.Parent.ID
	if env == uuid.Nil || id == uuid.Nil || r.Parent.Kind != db.ServerKind {
		return row, scope, ErrServerInput
	}
	var revision string
	switch r.Kind {
	case authz.ResourceParent:
		if r.Page == nil {
			row, err = s.authorizedRecord(ctx, a, authz.RelationViewer, env, id)
		} else {
			row, scope, err = s.readServer(ctx, a, env, id)
			if err == nil {
				revision, err = s.scopeRevision(a, row, scope, scope.overrides()[id])
			}
		}
	case authz.ResourceItem:
		if r.includeRole {
			scope.role, err = s.authorizer.AuthorizeItemRead(ctx, a, env, r.ResourceTarget)
			revision = string(scope.role)
		} else {
			err = s.authorizer.Authorize(ctx, a, authz.RelationViewer, r.Resource)
		}
		if err == nil {
			row, err = s.serverRecord(ctx, env, id)
		}
	default:
		return row, scope, ErrServerInput
	}
	if err != nil {
		return row, scope, err
	}
	if r.Provider == "" {
		r.Provider, r.Configuration, r.Scope = row.ProviderID, row.ConfigurationUpdatedAt.UnixMicro(), revision
	} else if r.Provider != row.ProviderID || r.Configuration != row.ConfigurationUpdatedAt.UnixMicro() || r.Scope != revision {
		return row, scope, authz.ErrNotFound
	}
	if row.InvalidBinding {
		return row, scope, ErrServerCredential
	}
	return row, scope, nil
}

func (s *Service) recheckRead(ctx context.Context, r *read) (row db.ServerRecord, scope readScope, err error) {
	err = s.locker.WithResourceAccess(ctx, r.Actor, func(ctx context.Context) error {
		var check error
		row, scope, check = s.readAccess(ctx, r)
		return check
	})
	return
}

func liveRead[T any](ctx context.Context, s *Service, r read, load func(context.Context, read, db.ServerRecord, readScope) (T, error)) (T, error) {
	var zero T
	release, err := s.acquire(ctx, s.slots[r.Provider].reads)
	if err != nil {
		return zero, err
	}
	defer release()
	row, scope, err := s.recheckRead(ctx, &r)
	if err != nil {
		return zero, err
	}
	if len(row.Members) != 0 {
		ctx = requestcontext.WithSharedRoute(ctx)
	}
	result, err := load(ctx, r, row, scope)
	if errors.Is(err, connector.ErrAuthentication) {
		s.InvalidateZoneReads(ctx, row.ID, "")
	}
	return result, err
}

func (s *Service) InvalidateZoneReads(ctx context.Context, serverID uuid.UUID, key string) {
	cleanup, cancel := requestcontext.Cleanup(ctx, time.Second)
	defer cancel()
	if err := s.store.InvalidateZoneReads(cleanup, serverID, key); err != nil {
		slog.ErrorContext(ctx, "zone cache invalidation failed", "server_id", serverID)
	}
}

func browse[T any](ctx context.Context, s *Service, r *read, load func(context.Context, read, db.ServerRecord, readScope) (T, error)) (T, db.ServerRecord, error) {
	var zero T
	if _, _, err := s.readAccess(ctx, r); err != nil {
		return zero, db.ServerRecord{}, err
	}
	result, err := liveRead(ctx, s, *r, load)
	row, _, denied := s.recheckRead(ctx, r)
	if denied != nil {
		return zero, db.ServerRecord{}, denied
	}
	return result, row, err
}

func (s *Service) browseZone(ctx context.Context, r read, detail *zoneDetail) (Zone, error) {
	r.includeRole = true
	initial, _, err := s.readAccess(ctx, &r)
	if err != nil {
		return Zone{}, err
	}
	z := zoneRead{detail: detail}
	if detail == nil {
		err = s.liveZone(ctx, r, &z)
	} else {
		err = s.readZone(ctx, r, &z)
	}
	err = s.deliverZone(ctx, r, initial, &z, err)
	if z.entry.ID != uuid.Nil && z.entry.Ciphertext == nil {
		// Release failed and unshareable fills. A superseded owner cannot
		// return a live value or a negative answer from the old reservation.
		cleanup, cancel := requestcontext.Cleanup(ctx, time.Second)
		defer cancel()
		removed, releaseErr := s.store.ReleaseZoneRead(cleanup, z.entry.ID)
		if err == nil || errors.Is(err, connector.ErrNotFound) || errors.Is(err, ErrServerChanged) {
			if releaseErr != nil {
				return Zone{}, releaseErr
			}
			if !removed {
				if !detail.allowCached {
					if detail.replaced {
						return Zone{}, db.ErrZoneReadBusy
					}
					detail.replaced = true
				}
				return Zone{}, ErrServerChanged
			}
		}
	}
	if err != nil {
		return Zone{}, err
	}
	return z.Zone, nil
}

func (s *Service) deliverZone(ctx context.Context, r read, initial db.ServerRecord, z *zoneRead, readErr error) error {
	row, scope, err := s.recheckRead(ctx, &r)
	if err != nil {
		return err
	}
	if readErr != nil && !errors.Is(readErr, connector.ErrNotFound) {
		return readErr
	}
	observed := &z.Zone
	if readErr != nil {
		observed = nil
		if len(row.Members) != 0 && !sameHealth(initial, row) {
			return ErrServerChanged
		}
	} else if !z.routeCurrent(row) {
		return ErrServerChanged
	}
	if z.entry.Ciphertext == nil && !z.EditPending {
		if err := s.observations.ObserveZone(ctx, row, r.ItemID, z.entry.ID, observed); err != nil {
			return err
		}
	}
	if readErr != nil || z.detail == nil {
		return readErr
	}
	// The shared value must not include roles or edit conditions.
	switch {
	case z.entry.Ciphertext != nil:
		err = s.store.CheckZoneRead(ctx, z.entry)
	case z.entry.ID != uuid.Nil:
		err = s.publishZone(ctx, z)
	case !z.EditPending:
		// Uncached reads have no claim to guard against deletion via an alias.
		stamp, pending, check := s.store.ZoneState(ctx, row.ID, z.key)
		if check != nil {
			return check
		}
		if pending || stamp != z.stamp {
			return ErrServerChanged
		}
	}
	if err != nil {
		return err
	}
	z.Role = scope.role
	if !z.EditPending {
		z.ZoneContext, err = s.ZoneContext(row, r.ItemID, z.stamp)
	}
	return err
}

func (s *Service) liveZone(ctx context.Context, r read, z *zoneRead) error {
	zone, err := liveRead(ctx, s, r, func(ctx context.Context, r read, row db.ServerRecord, scope readScope) (Zone, error) {
		return readMember(ctx, s, row, uuid.Nil, func(endpoint uuid.UUID, client connector.Client) (Zone, error) {
			var err error
			var zone Zone
			if z.detail == nil {
				var metadata connector.ZoneMetadata
				metadata, err = client.GetZoneMetadata(ctx, r.ItemID)
				zone = inventoryZone(metadata, scope.role)
			} else {
				readCtx := ctx
				if z.detail.allowCached {
					readCtx = requestcontext.WithZoneFeatures(ctx, z.revision)
				}
				zone, err = loadZone(readCtx, client, r.ItemID)
			}
			if err != nil {
				return Zone{}, err
			}
			if zone.ID != r.ItemID {
				return Zone{}, connector.ErrMalformed
			}
			zone.readRoute = readFrom(row, endpoint)
			return zone, nil
		})
	})
	z.Zone = zone
	return err
}

func readClient[T any](ctx context.Context, s *Service, r read, load func(context.Context, connector.Client) (T, error)) (T, error) {
	result, _, err := browse(ctx, s, &r, func(ctx context.Context, _ read, row db.ServerRecord, _ readScope) (T, error) {
		return readMember(ctx, s, row, uuid.Nil, func(_ uuid.UUID, client connector.Client) (T, error) {
			return load(ctx, client)
		})
	})
	return result, err
}

// Authorization runs under a short membership lock on unsafe routes.
// The probe itself uses the original request, outside that lock.
func (s *Service) probe(ctx context.Context, actor authz.Principal, provider string, check func(context.Context) error, call func() error) error {
	release, err := s.acquire(ctx, s.slots[provider].reads)
	if err != nil {
		return err
	}
	defer release()
	if err := s.locker.WithResourceAccess(ctx, actor, check); err != nil {
		return err
	}
	err = call()
	if denied := s.locker.WithResourceAccess(ctx, actor, check); denied != nil {
		return denied
	}
	return err
}

func (s *Service) checkRegistration(ctx context.Context, r db.ServerRecord) error {
	row, err := s.serverRecord(ctx, r.EnvironmentID, r.ID)
	if err != nil {
		return err
	}
	if row.ProviderID != r.ProviderID || !row.ConfigurationUpdatedAt.Equal(r.ConfigurationUpdatedAt) {
		return ErrServerChanged
	}
	return nil
}
