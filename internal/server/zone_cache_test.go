package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/db"
)

// A listing or write retires the claim before the owner can publish.
type retiredZoneStore struct {
	*serverTestStore
	remaining int
}

func (*retiredZoneStore) ClaimZoneRead(_ context.Context, claim db.ZoneRead) (db.ZoneRead, error) {
	return claim, nil
}
func (s *retiredZoneStore) PublishZoneRead(context.Context, db.ZoneRead, uuid.UUID, uint64) error {
	if s.remaining == 0 {
		return nil
	}
	s.remaining--
	return ErrServerChanged
}
func (*retiredZoneStore) ReleaseZoneRead(context.Context, uuid.UUID) (bool, error) { return false, nil }

func TestZoneReadBoundsRetiredFills(t *testing.T) {
	client := &zoneReadClient{model: connector.RecordModelRRsets}
	store := &retiredZoneStore{serverTestStore: &serverTestStore{}}
	s, r := testZoneReader(t, store, client, serverTestAuthorizer{})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	store.remaining = 1
	zone, err := s.GetZone(ctx, r.Actor, r.EnvironmentID, r.Parent.ID, r.ItemID, false)
	if err != nil || zone.ID != r.ItemID || client.reads != 2 {
		t.Fatalf("live refresh: zone=%q, err=%v, reads=%d; want replacement", zone.ID, err, client.reads)
	}
	for _, allowCached := range []bool{true, false} {
		store.remaining = 2
		client.reads = 0
		zone, err := s.GetZone(ctx, r.Actor, r.EnvironmentID, r.Parent.ID, r.ItemID, allowCached)
		if !errors.Is(err, db.ErrZoneReadBusy) || zone.ID != "" || client.reads != 2 {
			t.Fatalf("allow cached=%t: zone=%q, err=%v, reads=%d; want busy after two reads", allowCached, zone.ID, err, client.reads)
		}
	}
}
