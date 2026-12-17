//go:build integration

package jobs

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/izenadns/izena/internal/secrets"
)

func TestInstallationWorkKey(t *testing.T) {
	pool := startPool(t)
	var raw [secrets.MasterKeySize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	key, err := secrets.NewMasterKey(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	first, err := InstallationKey(ctx, pool, key)
	if err != nil {
		t.Fatal(err)
	}
	second, err := InstallationKey(ctx, pool, key)
	if err != nil {
		t.Fatal(err)
	}
	a, err := first.KeyedDigest("test", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.KeyedDigest("test", nil)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("the work key changed on restart")
	}
	raw[0] ^= 1
	wrong, err := secrets.NewMasterKey(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InstallationKey(ctx, pool, wrong); err == nil {
		t.Fatal("accepted a different installation key")
	}
}
