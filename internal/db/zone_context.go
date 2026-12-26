package db

import (
	"context"
	"encoding/hex"

	"github.com/google/uuid"
)

// The suffix is a keyed digest of the opaque ID. Aliases use the same
// provider and target. No DNS names, records or deletion history are kept.
const storeContextKey = "'zone-context:' || s.provider_id || ':' || s.target_key || ':'"
const zoneStateKey = storeContextKey + " || ?"

// A registration's old edit conditions are unusable once the final binding
// to this store is gone. Keep markers while even one alias remains. A colon in the
// remainder belongs to a longer target, never to the base64url digest.
func (p *Pool) retireZoneContexts(ctx context.Context, provider, target string) error {
	prefix := "zone-context:" + provider + ":" + target + ":"
	_, err := p.transaction(ctx).sql.ExecContext(ctx, `DELETE FROM system_state
 WHERE substr(key,1,length(?)) = ? AND substr(key,length(?)+1) NOT LIKE '%:%' AND NOT EXISTS
 (SELECT 1 FROM servers WHERE provider_id=? AND target_key=?)`, prefix, prefix, prefix, provider, target)
	return queryError("retire DNS edit conditions", err)
}

func (p *Pool) rotateZoneContext(ctx context.Context, eventID uuid.UUID, key string) error {
	return requireDispatchChange(p.transaction(ctx).sql.ExecContext(ctx, `INSERT INTO system_state (key,value)
 SELECT `+zoneStateKey+`, ? FROM dns_dispatch_targets s WHERE s.id = ?
 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, key, eventID[:], eventID))
}

// ZoneState samples the edit barrier and both identity markers in one statement.
func (p *Pool) ZoneState(ctx context.Context, id uuid.UUID, key string) (string, bool, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return "", false, err
	}
	var zone, store []byte
	var pending bool
	err = q.NewSelect().TableExpr("servers s").
		ColumnExpr(`m.value, g.value, EXISTS (
			SELECT 1 FROM dns_dispatch_targets d
			WHERE d.provider_id=s.provider_id AND d.target_key=s.target_key AND d.deadline>?
				AND (d.effect='create' OR (d.effect IN ('delete','deleting') AND d.zone_key=?)))`, p.clockMicros(), key).
		Join("LEFT JOIN system_state g ON g.key = "+storeContextKey).
		Join("LEFT JOIN system_state m ON m.key = "+zoneStateKey, key).
		Where("s.id=?", id).Scan(ctx, &zone, &store, &pending)
	if err != nil {
		return "", false, queryError("read zone edit conditions", err)
	}
	if len(store) == 0 && len(zone) == 0 {
		return "", pending, nil
	}
	return hex.EncodeToString(store) + "." + hex.EncodeToString(zone), pending, nil
}
