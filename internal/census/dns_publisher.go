package census

import (
	"context"

	"github.com/google/uuid"
)

// Decoded reports belong to one lease, not to the Reports instance shared
// by concurrent overview requests.
func (r *Reports) configurePublisher(p *Publisher) {
	var cache publications
	p.reset = func() { cache = nil }
	p.read = func(ctx context.Context) (Snapshot, map[uuid.UUID]string, error) {
		rows, err := r.pool.ReadInventory(ctx, uuid.Nil, nil, 0, cache.nonces()...)
		if err != nil {
			return Snapshot{}, nil, err
		}
		view, names := r.project(ctx, rows, nil, &cache, metricView)
		return view, names, nil
	}
}
