import { describe, expect, it } from 'vite-plus/test'

import {
  deriveServerIssue,
  formatMetricsFreshness,
  formatZoneKindLabel,
  groupRecordTypes,
} from './census-summary'

describe('census-summary helpers', () => {
  it('classifies connection failures and incomplete reads without exposing internal census jargon', () => {
    const server = {
      id: 's1',
      name: 'Primary',
      provider: 'fixture',
      provider_name: 'Fixture DNS',
      test_status: 'passed',
      test_code: 'ok',
      zones_read: true,
      incomplete: false,
      zone_count: 5,
      record_count: 20,
    } as const
    expect(deriveServerIssue(server)).toBeNull()
    expect(
      deriveServerIssue({
        ...server,
        test_status: 'failed',
        test_code: 'timeout',
        zones_read: false,
        zone_count: null,
        record_count: null,
      }),
    ).toEqual({ label: 'Unreachable', tone: 'error' })
    expect(
      deriveServerIssue({ ...server, incomplete: true, record_count: null }),
    ).toEqual({ label: 'Record count incomplete', tone: 'warning' })
    const untested = { ...server, test_status: 'untested' as const }
    expect(deriveServerIssue(untested)).toBeNull()
    expect(
      deriveServerIssue({
        ...untested,
        zones_read: false,
        incomplete: true,
        zone_count: null,
        record_count: null,
      }),
    ).toEqual({ label: 'Zone list unavailable', tone: 'warning' })
  })

  it('aggregates overflow record types past the visible cap', () => {
    const byType = Array.from({ length: 10 }, (_, index) => ({
      type: `TYPE${index + 1}`,
      count: 10 - index,
    }))
    const grouped = groupRecordTypes(
      { complete: true, models: ['rrsets'], by_type: byType },
      8,
    )
    expect(grouped.observedTotal).toBe(55)
    expect(grouped.rows).toHaveLength(8)
    expect(grouped.rows[7]).toEqual({
      type: 'OTHER',
      count: 6,
      hiddenTypeCount: 3,
    })

    expect(
      groupRecordTypes({
        complete: true,
        models: ['rrsets'],
        by_type: [{ type: 'A', count: 0 }],
      }),
    ).toEqual({ rows: [], observedTotal: 0 })
  })

  it('formats metrics freshness in plain language', () => {
    const now = Date.parse('2026-12-07T19:05:00Z')
    expect(formatMetricsFreshness(null, now, true)).toMatchObject({
      statusLabel: 'Collecting metrics…',
      tone: 'muted',
    })
    const fresh = formatMetricsFreshness('2026-12-07T19:04:00Z', now, false)
    expect(fresh.statusLabel).toMatch(/^Metrics gathered /)
    expect(fresh.statusLabel).not.toMatch(/census/i)
    expect(fresh.tone).toBe('success')

    expect(
      formatMetricsFreshness('2026-12-07T19:04:00Z', now, true),
    ).toMatchObject({
      statusLabel: `${fresh.statusLabel} · Refresh pending`,
      fullTimestamp: fresh.fullTimestamp,
      tone: 'muted',
    })
    expect(
      formatMetricsFreshness('2026-12-07T18:30:00Z', now, false),
    ).toMatchObject({
      tone: 'warning',
    })
    expect(formatZoneKindLabel('native')).toBe('Native')
    expect(formatZoneKindLabel('custom')).toBe('Custom')
  })
})
