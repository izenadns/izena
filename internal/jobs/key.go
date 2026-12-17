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

// InstallationKey binds the disposable reports and job payloads to this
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
			if err := checkExistingCredential(ctx, pool, key); err != nil {
				return err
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

// Before the first marker is written, an existing sealed connection field is
// the only available check on an upgraded installation.
func checkExistingCredential(ctx context.Context, pool *db.Pool, key secrets.MasterKey) error {
	var after uuid.UUID
	for {
		records, err := pool.ListServerBatch(ctx, after, 128)
		if err != nil {
			return err
		}
		for i := range records {
			record := &records[i]
			for field, secret := range record.EncryptedSecrets {
				plain, err := key.Decrypt(secrets.Envelope(secret), secrets.ConnectionFieldAAD(record.ID.String(), record.ProviderID, field))
				clear(plain)
				if err != nil {
					return secrets.ErrInvalidKey
				}
				return nil
			}
			after = record.ID
		}
		if len(records) < 128 {
			return nil
		}
	}
}
