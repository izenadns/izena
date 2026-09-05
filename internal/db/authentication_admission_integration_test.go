//go:build integration

package db_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/admission"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
	"github.com/izenadns/izena/internal/secrets"
)

func admissionPool(t *testing.T) *db.Pool {
	t.Helper()
	p, err := db.NewPool(integrationDatabaseURL(t), config.DatabaseConfig{MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute, StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close(context.Background()) })
	if err := migrations.NewRunnerWithTimeout(p, 20*time.Second).Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAuthenticationAdmissionIsAtomicAcrossPostgresPools(t *testing.T) {
	first, second := admissionPool(t), admissionPool(t)
	bucket := sha256.Sum256([]byte(uuid.NewString()))
	t.Cleanup(func() {
		_, _ = first.Exec(context.Background(), "delete from izena.authentication_admission where bucket = $1", bucket[:])
	})
	if allowed, _, err := first.TakeAuthenticationAdmission(t.Context(), bucket[:], 10); err != nil || !allowed {
		t.Fatal("initial admission failed")
	}
	// Pin this test window across a possible wall-clock minute boundary.
	if _, err := first.Exec(t.Context(), "update izena.authentication_admission set window_end = statement_timestamp() + interval '1 hour' where bucket = $1", bucket[:]); err != nil {
		t.Fatal(err)
	}
	var allowed atomic.Int32
	var group sync.WaitGroup
	for index := range 40 {
		pool := first
		if index%2 == 1 {
			pool = second
		}
		group.Go(func() {
			ok, retry, err := pool.TakeAuthenticationAdmission(t.Context(), bucket[:], 10)
			if err != nil || retry <= 0 {
				t.Errorf("concurrent admission: %v", err)
				return
			}
			if ok {
				allowed.Add(1)
			}
		})
	}
	group.Wait()
	if allowed.Load() != 9 {
		t.Fatalf("concurrent pools admitted %d plus the seed; want total 10", allowed.Load())
	}
	var attempts int
	if err := first.QueryRow(t.Context(), "select attempts from izena.authentication_admission where bucket = $1", bucket[:]).Scan(&attempts); err != nil || attempts != 11 {
		t.Fatal("blocked counter did not saturate safely")
	}
	if _, err := first.Exec(t.Context(), "update izena.authentication_admission set window_end = statement_timestamp() - interval '1 minute' where bucket = $1", bucket[:]); err != nil {
		t.Fatal(err)
	}
	if ok, retry, err := second.TakeAuthenticationAdmission(t.Context(), bucket[:], 10); err != nil || !ok || retry <= 0 || retry > time.Minute {
		t.Fatal("expired minute window did not reset using the database clock")
	}
}

func TestAuthenticationAdmissionSharesKeyedIdentitiesAndCleansOnlyExpiredBuckets(t *testing.T) {
	first, second := admissionPool(t), admissionPool(t)
	material := make([]byte, secrets.MasterKeySize)
	if _, err := rand.Read(material); err != nil {
		t.Fatal(err)
	}
	key, err := secrets.NewMasterKey(material)
	if err != nil {
		t.Fatal(err)
	}
	for _, identity := range []string{"credentials/global", "credentials/address/192.0.2.1"} {
		bucket, err := key.KeyedDigest("authentication-admission", []byte(identity))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = first.Exec(context.Background(), "delete from izena.authentication_admission where bucket = $1", bucket)
		})
	}
	left, err := admission.NewLimiter(first, key)
	if err != nil {
		t.Fatal(err)
	}
	right, err := admission.NewLimiter(second, key)
	if err != nil {
		t.Fatal(err)
	}
	for index := range 10 {
		limiter := left
		if index%2 == 1 {
			limiter = right
		}
		release, _, err := limiter.Acquire(t.Context(), admission.Credentials, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		release()
		if index == 0 {
			// Keep this shared-window assertion deterministic across minute edges.
			for _, identity := range []string{"credentials/global", "credentials/address/192.0.2.1"} {
				bucket, err := key.KeyedDigest("authentication-admission", []byte(identity))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := first.Exec(t.Context(), "update izena.authentication_admission set window_end = statement_timestamp() + interval '1 hour' where bucket = $1", bucket); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if _, _, err := right.Acquire(t.Context(), admission.Credentials, "192.0.2.1"); !errors.Is(err, admission.ErrLimited) {
		t.Fatal("replicas did not share address admission")
	}
	if count, err := first.DeleteExpiredAdmissionBuckets(t.Context(), 256); err != nil || count != 0 {
		t.Fatal("admission cleanup removed live counters")
	}
	for _, identity := range []string{"credentials/global", "credentials/address/192.0.2.1"} {
		bucket, err := key.KeyedDigest("authentication-admission", []byte(identity))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := first.Exec(t.Context(), "update izena.authentication_admission set window_end = statement_timestamp() - interval '3 minutes' where bucket = $1", bucket); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if count, err := first.DeleteExpiredAdmissionBuckets(t.Context(), 1); err != nil || count != 1 {
			t.Fatal("expired admission cleanup did not respect its batch cap")
		}
	}
	if count, err := first.DeleteExpiredAdmissionBuckets(t.Context(), 1); err != nil || count != 0 {
		t.Fatal("admission cleanup was not idempotent")
	}
}
