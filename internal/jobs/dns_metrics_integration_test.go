//go:build integration

package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/observability"
)

func TestMetricPublisherHandoverReusesInventory(t *testing.T) {
	ctx := t.Context()
	service := &testProvider{t: t}
	key := jobKey(t)
	checkPublisherHandover(t, func(a *db.Pool, env db.EnvironmentRecord) publisherFixture {
		now := env.CreatedAt
		provider := "test-" + uuid.NewString()
		record, err := a.CreateServer(ctx, db.ServerRecord{ID: uuid.New(), Name: "primary", EnvironmentID: env.ID,
			ProviderID: provider, TargetKey: "host", CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.DeleteServer(context.WithoutCancel(ctx), env.ID, record.ID) })
		return publisherFixture{
			publisher: func(pool *db.Pool) *census.Publisher { return census.NewPublisher(pool, census.NewReports(pool, key)) },
			queue: func(pool *db.Pool, metrics *observability.Metrics) *db.JobQueue {
				return NewDNS(pool, service, census.NewReports(pool, key), Config{Providers: []string{provider}, HealthTimeout: time.Second, Metrics: metrics}).JobQueue
			},
			sample: "izena_zone_info{",
		}
	})
	if service.reads.Load() != 1 {
		t.Fatal("handover repeated inventory")
	}
}
