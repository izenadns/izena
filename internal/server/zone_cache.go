package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
)

func zoneBinding(row db.ZoneRead) []byte {
	return fmt.Appendf(nil, "izena:zone:v2:%s:%s:%s:%s:%d", row.ServerID, row.ZoneKey,
		row.Revision, row.ID, row.ExpiresAt)
}

func waitForFill(ctx context.Context, delay time.Duration) time.Duration {
	select {
	case <-time.After(delay):
	case <-ctx.Done():
	}
	return min(delay*2, 250*time.Millisecond)
}

// A hit borrows an existing value. A fill owns only the empty reservation
// until its result has passed the same delivery checks as a live read.
type zoneRead struct {
	Zone
	entry                db.ZoneRead
	key, stamp, revision string
	detail               *zoneDetail
}

func (s *Service) readZone(ctx context.Context, r read, z *zoneRead) error {
	provider := s.registry.provider(r.Provider)
	if provider == nil {
		return ErrInvalidServer
	}
	var build [32]byte
	if p, ok := provider.(interface{ CacheRevision() [32]byte }); ok {
		build = p.CacheRevision()
	}
	binding, err := s.revision("zone-read-v1", r.EnvironmentID, r.Parent.ID, r.Provider, r.Configuration, build)
	if err != nil {
		return err
	}
	z.revision = binding
	key, err := ZoneKey(s.workKey, r.ItemID)
	if err != nil {
		return err
	}
	stamp, pending, err := s.store.ZoneState(ctx, r.Parent.ID, key)
	if err != nil {
		return err
	}
	z.key, z.stamp = key, stamp
	if !pending {
		z.entry, err = s.joinZoneRead(ctx, r, z)
		if err != nil {
			return err
		}
	}
	if z.entry.Ciphertext == nil {
		err = s.liveZone(ctx, r, z)
		z.EditPending = pending
	}
	current, editPending, check := s.store.ZoneState(ctx, r.Parent.ID, key)
	if check != nil {
		return check
	}
	if stamp != current || pending != editPending {
		return ErrServerChanged
	}
	return err
}

// The database expires each fill. Waiters can join any live replacement
// within the request deadline, but may not start a third fill.
type zoneDetail struct {
	allowCached bool
	owner       uuid.UUID
	replaced    bool
}

func (w *zoneDetail) next(ctx context.Context, pool Store, claim db.ZoneRead) (db.ZoneRead, error) {
	if claim.Refreshing {
		return pool.ClaimZoneRead(ctx, claim)
	}
	row, err := pool.FindZoneRead(ctx, claim.ServerID, claim.ZoneKey, claim.Revision)
	if err != nil || row.Ciphertext != nil {
		return row, err
	}
	if row.ID == uuid.Nil {
		if w.replaced {
			return db.ZoneRead{}, db.ErrZoneReadBusy
		}
		// Another reader may win between the lookup and the claim.
		row, err = pool.ClaimZoneRead(ctx, claim)
	}
	if row.ID != uuid.Nil && row.ID != w.owner {
		w.replaced = w.owner != uuid.Nil
		w.owner = row.ID
	}
	return row, err
}

func (s *Service) joinZoneRead(ctx context.Context, r read, z *zoneRead) (db.ZoneRead, error) {
	claim := db.ZoneRead{
		ID: uuid.New(), ServerID: r.Parent.ID, ZoneKey: z.key,
		Revision: z.revision + z.stamp, Refreshing: !z.detail.allowCached,
	}
	var busySince time.Time
	delay := time.Duration(25+claim.ID[0]%10) * time.Millisecond
	for ctx.Err() == nil {
		row, err := z.detail.next(ctx, s.store, claim)
		if errors.Is(err, db.ErrDispatchBusy) {
			// A prolonged dispatch permits a live read without publication.
			if busySince.IsZero() {
				busySince = time.Now()
			} else if time.Since(busySince) >= time.Second {
				return db.ZoneRead{}, nil
			}
			delay = waitForFill(ctx, delay)
			continue
		}
		if err != nil {
			return db.ZoneRead{}, err
		}
		if row.ID == uuid.Nil || row.ID == claim.ID {
			return row, nil
		}
		busySince = time.Time{}
		if row.Ciphertext == nil {
			delay = waitForFill(ctx, delay)
			continue
		}
		envelope := secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: row.Nonce, Ciphertext: row.Ciphertext}
		plain, err := s.workKey.Decrypt(envelope, zoneBinding(row))
		if err == nil && json.Unmarshal(plain, &z.Zone) == nil && z.ID == r.ItemID {
			return row, nil
		}
		if _, err := s.store.ReleaseZoneRead(ctx, row.ID); err != nil {
			return db.ZoneRead{}, err
		}
		z.Zone = Zone{}
	}
	return db.ZoneRead{}, ctx.Err()
}

func (s *Service) publishZone(ctx context.Context, z *zoneRead) error {
	if z.RecordInventoryIncomplete || z.DNSSECUnavailable {
		return nil
	}
	data, err := json.Marshal(&z.Zone)
	if err != nil || len(data) > db.MaxZoneBytes {
		return nil
	}
	row := z.entry
	envelope, err := s.workKey.Encrypt(data, zoneBinding(row))
	if err != nil {
		return err
	}
	row.Nonce, row.Ciphertext = envelope.Nonce, envelope.Ciphertext
	err = s.store.PublishZoneRead(ctx, row, z.EndpointID, z.RouteRevision)
	if errors.Is(err, db.ErrZoneReadBusy) {
		// Expired or at capacity. Only the owner may use this result.
		return nil
	}
	if err == nil {
		z.entry = row
	}
	return err
}
