package jobs

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/secrets"
)

func jobKey(t *testing.T) secrets.MasterKey {
	t.Helper()
	var raw [secrets.MasterKeySize]byte
	rand.Read(raw[:])
	key, err := secrets.NewMasterKey(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestFlushKeyAndBinding(t *testing.T) {
	key, id := jobKey(t), uuid.New()
	scope := flushScope{Provider: "test", Apex: "private.example."}
	boundary := time.Unix(100, 0).UTC()
	batch := func(provider, apex string, server uuid.UUID, revision int64, completed time.Time) flushKey {
		t.Helper()
		args, err := (flushScope{Provider: provider, Apex: apex}).seal(key, server, revision, completed)
		if err != nil {
			t.Fatal(err)
		}
		return args.Key
	}
	args, err := scope.seal(key, id, 42, boundary.Add(-time.Microsecond))
	if err != nil || args.Key.End != boundary.UnixMicro() || args.Key != batch(scope.Provider, scope.Apex, id, 42, boundary.Add(-flushInterval)) {
		t.Fatal("half-open completion interval changed")
	}
	if encoded, err := json.Marshal(args); err != nil || bytes.Contains(encoded, []byte(scope.Apex)) {
		t.Fatal("queue payload disclosed an apex")
	}
	if got, err := args.open(key); err != nil || got != scope {
		t.Fatal("batch did not round trip")
	}
	next := batch(scope.Provider, scope.Apex, id, 42, boundary)
	if next.End != boundary.Add(flushInterval).UnixMicro() {
		t.Fatal("boundary did not start a new interval")
	}
	for _, changed := range []flushKey{
		next, batch("other", scope.Apex, id, 42, boundary.Add(-1)),
		batch(scope.Provider, "other.example.", id, 42, boundary.Add(-1)),
		batch(scope.Provider, scope.Apex, uuid.New(), 42, boundary.Add(-1)),
		batch(scope.Provider, scope.Apex, id, 43, boundary.Add(-1)),
	} {
		args.Key = changed
		if _, err := args.open(key); err == nil {
			t.Fatal("accepted a different batch key")
		}
	}
}
