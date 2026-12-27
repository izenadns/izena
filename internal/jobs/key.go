package jobs

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"slices"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
)

const installation = "coordination.installation.v1"

// InstallationKey verifies the master key and derives a work key for this
// installation. Only a public random ID and its authenticator go into SQL.
func InstallationKey(ctx context.Context, pool *db.Pool, key secrets.MasterKey) (secrets.MasterKey, error) {
	var result secrets.MasterKey
	err := pool.Lock(ctx, func(ctx context.Context) error {
		state, err := pool.LoadStates(ctx, installation)
		if err != nil {
			return err
		}
		marker, exists := state[installation]
		if !exists {
			active, err := pool.HasInstallationState(ctx)
			if err != nil {
				return err
			}
			if active {
				return secrets.ErrInvalidKey
			}
			id := uuid.New()
			mac, err := key.KeyedDigest(installation, id[:])
			if err != nil {
				return err
			}
			marker = slices.Concat(id[:], mac)
			if err := pool.SaveState(ctx, installation, marker); err != nil {
				return err
			}
		}
		if len(marker) != 16+sha256.Size {
			return secrets.ErrInvalidKey
		}
		mac, err := key.KeyedDigest(installation, marker[:16])
		if err != nil || !hmac.Equal(mac, marker[16:]) {
			return secrets.ErrInvalidKey
		}
		raw, err := key.KeyedDigest("coordination.work.v1", marker[:16])
		if err != nil {
			return err
		}
		defer clear(raw)
		result, err = secrets.NewMasterKey(raw)
		return err
	})
	return result, err
}
