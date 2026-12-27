package census

import (
	"context"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
)

// ActivityReader projects a shared activity snapshot when no inventory contributes to it.
func ActivityReader(pool *db.Pool) EnvironmentReader {
	return func(ctx context.Context, id uuid.UUID, scope db.EnvironmentTargets, days int) (Snapshot, error) {
		view, _, err := activityView(ctx, pool, id, scope, days)
		return view, err
	}
}

func activityView(ctx context.Context, pool *db.Pool, id uuid.UUID, scope db.EnvironmentTargets, days int) (Snapshot, map[uuid.UUID]string, error) {
	rows, err := pool.ReadCensus(ctx, id, scope, days)
	if err != nil {
		return Snapshot{}, nil, err
	}
	view, names := environmentView(rows)
	return view, names, nil
}
