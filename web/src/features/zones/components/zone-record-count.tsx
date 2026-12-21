import { useEffect, useState } from 'react'
import { formatUTCTimestamp } from '@/lib/format/date'
import type { Zone } from '../api'

const staleAfterMs = 15 * 60_000

// All rows on a page usually share one census. Wake the table at the next
// change, including when continuation pages have different observations.
export function useZoneCountTime(zones: Zone[], clock: number) {
  const [tick, setTick] = useState(0)
  const now = Math.max(clock, tick)
  let next = Infinity
  for (const { observed_counts: counts } of zones) {
    if (!counts) continue
    const expires = Date.parse(counts.expires_at)
    if (expires > now) {
      const stale = Date.parse(counts.observed_at) + staleAfterMs
      next = Math.min(next, expires, stale > now ? stale : Infinity)
    }
  }
  useEffect(() => {
    if (!Number.isFinite(next)) return
    const timer = window.setTimeout(
      () => setTick(Date.now()),
      next - Date.now(),
    )
    return () => window.clearTimeout(timer)
  }, [next])
  return now
}

export function ZoneRecordCount({
  counts,
  measure,
  now,
}: {
  counts: Zone['observed_counts']
  measure: 'rrset_count' | 'record_count'
  now: number | undefined
}) {
  if (!counts || now === undefined || Date.parse(counts.expires_at) <= now)
    return '—'
  const value = counts[measure]
  if (value == null) return '—'

  const stale = now - Date.parse(counts.observed_at) >= staleAfterMs
  return (
    <span title={`As of ${formatUTCTimestamp(counts.observed_at)}`}>
      {stale && <span className="text-text-muted font-sans">Stale </span>}
      {value}
    </span>
  )
}
