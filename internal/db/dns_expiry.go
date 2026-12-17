package db

import (
	"context"
)

func (p *Pool) ExpireDNS(ctx context.Context) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	if _, err := q.NewDelete().Table("dns_dispatch_targets").Where("deadline <= ?", p.clockMicros()).Exec(ctx); err != nil {
		return queryError("expire DNS dispatch targets", err)
	}
	return nil
}
