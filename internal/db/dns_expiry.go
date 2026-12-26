package db

import "context"

func (p *Pool) ExpireDNS(ctx context.Context) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	// A slow owner still needs the empty row to detect supersession.
	// Abandoned claims are replaced on access or evicted at capacity.
	if _, err := q.NewDelete().Model((*ZoneRead)(nil)).Where("ciphertext IS NOT NULL AND expires_at <= ?", p.clockMicros()).Exec(ctx); err != nil {
		return queryError("expire zone reads", err)
	}
	_, err = q.NewDelete().Table("dns_dispatch_targets").Where("deadline <= ?", p.clockMicros()).Exec(ctx)
	return queryError("expire DNS dispatch targets", err)
}
