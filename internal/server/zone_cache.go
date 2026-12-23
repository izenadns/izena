package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/izenadns/izena/internal/secrets"
)

func zoneBinding(row db.ZoneRead) []byte {
	return fmt.Appendf(nil, "izena:zone:v2:%s:%s:%s:%s:%d", row.ServerID, row.ZoneKey,
		row.Revision, row.ID, row.StartedAt)
}

func (m *Service) zoneKey(id string) (string, error) {
	digest, err := m.workKey.KeyedDigest("zone-id-v1", []byte(id))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(digest), nil
}

func waitForFill(ctx context.Context, delay time.Duration) time.Duration {
	select {
	case <-time.After(delay):
	case <-ctx.Done():
	}
	return min(delay*2, 250*time.Millisecond)
}

func (m *Service) liveZone(ctx context.Context, r read, zone *Zone) error {
	release, err := m.acquire(ctx, m.slots[r.Provider].reads)
	if err != nil {
		return err
	}
	defer release()
	row, _, err := m.recheckRead(ctx, &r)
	if err != nil {
		return err
	}
	client, err := m.clientFromRecord(row)
	if err != nil {
		return err
	}
	value, err := loadZone(ctx, client, r.ZoneID)
	if err != nil {
		return err
	}
	if value.ID != r.ZoneID {
		return connector.ErrMalformed
	}
	*zone = value
	return nil
}

func (m *Service) readZone(ctx context.Context, r read, zone *Zone) error {

	key, err := m.zoneKey(r.ZoneID)
	if err != nil || !m.HasProvider(r.Provider) {
		return ErrInvalidServer
	}
	claim := db.ZoneRead{
		ID: uuid.New(), ServerID: r.ServerID, ZoneKey: key,
		Revision: r.CacheRevision, Refreshing: !r.AllowCached,
	}
	// Allow one replacement for a disconnected owner. Never queue a burst
	// of callers behind a succession of failed or unshareable reads.
	var owner uuid.UUID
	var replaced bool
	start := time.Now()
	delay := time.Duration(25+claim.ID[0]%10) * time.Millisecond
	for ctx.Err() == nil {
		var row db.ZoneRead
		if r.AllowCached {
			row, err = m.store.FindZoneRead(ctx, r.ServerID, claim.ZoneKey, claim.Revision)
			if err != nil {
				return err
			}
		}
		if row.Ciphertext == nil && (time.Since(start) >= db.ZoneReadLifetime || (replaced && row.ID != owner)) {
			return db.ErrZoneReadBusy
		}
		if row.ID == uuid.Nil {
			row, err = m.store.ClaimZoneRead(ctx, claim)
			if errors.Is(err, db.ErrZoneReadBusy) {
				// Give an in-flight write a chance to finish before deferring
				// the burst. Explicit refreshes never join another refresh.
				if r.AllowCached && time.Since(start) < time.Second {
					delay = waitForFill(ctx, delay)
					continue
				}
				return db.ErrZoneReadBusy
			}
			if err != nil {
				return err
			}
		}
		switch {
		case row.ID == uuid.Nil:
			return m.liveZone(ctx, r, zone)
		case row.ID == claim.ID:
			return m.fillZone(ctx, r, zone, row)
		case row.Ciphertext == nil:
			if row.ID != owner {
				replaced = owner != uuid.Nil
				owner = row.ID
			}
			delay = waitForFill(ctx, delay)
		default:
			envelope := secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: row.Nonce, Ciphertext: row.Ciphertext}
			plain, err := m.workKey.Decrypt(envelope, zoneBinding(row))
			if err != nil || json.Unmarshal(plain, zone) != nil || zone.ID != r.ZoneID {
				// Retire only the damaged entry. Competing callers can share its replacement.
				if _, err := m.store.ReleaseZoneRead(ctx, row.ID); err != nil {
					return err
				}
				*zone = Zone{}
				continue
			}
			zone.ReadID = row.ID
			return nil
		}
	}
	return ctx.Err()
}

func (m *Service) fillZone(ctx context.Context, r read, zone *Zone, row db.ZoneRead) error {
	err := m.liveZone(ctx, r, zone)
	if err == nil {
		var published bool
		published, err = m.publishZone(ctx, zone, row)
		if published && err == nil {
			zone.ReadID = row.ID
			return nil
		}
	}
	cleanup, cancel := requestcontext.Cleanup(ctx, time.Second)
	defer cancel()
	removed, releaseErr := m.store.ReleaseZoneRead(cleanup, row.ID)
	if err != nil {
		return err
	}
	if releaseErr != nil {
		return releaseErr
	}
	if !removed {
		return ErrServerChanged
	}
	return nil
}

func (m *Service) publishZone(ctx context.Context, zone *Zone, row db.ZoneRead) (bool, error) {
	if zone.RecordInventoryIncomplete || zone.DNSSECUnavailable {
		return false, nil
	}
	data, err := json.Marshal(zone)
	if err != nil || len(data) > db.MaxZoneBytes {
		return false, nil
	}
	envelope, err := m.workKey.Encrypt(data, zoneBinding(row))
	if err != nil {
		return false, err
	}
	row.Nonce, row.Ciphertext = envelope.Nonce, envelope.Ciphertext
	return m.store.PublishZoneRead(ctx, row)
}
