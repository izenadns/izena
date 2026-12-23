import { describe, expect, it } from 'vite-plus/test'

import {
  deriveServerIssue,
  formatMetricsFreshness,
  formatProviderLabel,
  formatShortUTCDate,
  formatZoneKindLabel,
  groupRecordTypes,
} from './census-summary'

describe('census-summary helpers', () => {
  it('formats known and custom DNS provider labels cleanly', () => {
    expect(formatProviderLabel('powerdns-authoritative')).toBe('PowerDNS')
    expect(formatProviderLabel('cloudflare')).toBe('Cloudflare')
    expect(formatProviderLabel('unknown')).toBe('Unknown')
    expect(formatProviderLabel('  ')).toBe('Unknown')
    expect(formatProviderLabel('route-53')).toBe('Route 53')
  })

  it('classifies connection failures and incomplete reads without exposing internal census jargon', () => {
    expect(
      deriveServerIssue({
        id: 's1',
        name: 'Healthy primary',
        provider: 'powerdns-authoritative',
        test_status: 'passed',
        test_code: 'ok',
        zones_read: true,
        incomplete: false,
        zone_count: 5,
        record_count: 20,
      }),
    ).toBeNull()

    const unreachable = deriveServerIssue({
      id: 's2',
      name: 'Frankfurt secondary',
      provider: 'powerdns-authoritative',
      test_status: 'failed',
      test_code: 'timeout',
      zones_read: false,
      incomplete: false,
      zone_count: null,
      record_count: null,
    })
    expect(unreachable).toEqual({ label: 'Unreachable', tone: 'error' })

    const incomplete = deriveServerIssue({
      id: 's3',
      name: 'Gasteiz edge',
      provider: 'cloudflare',
      test_status: 'passed',
      test_code: 'ok',
      zones_read: true,
      incomplete: true,
      zone_count: 2,
      record_count: null,
    })
    expect(incomplete).toEqual({
      label: 'Record count incomplete',
      tone: 'warning',
    })

    // Readable untested connections display their zone/record counts cleanly without an issue badge.
    expect(
      deriveServerIssue({
        id: 's4',
        name: 'Untested readable',
        provider: 'powerdns-authoritative',
        test_status: 'untested',
        zones_read: true,
        incomplete: false,
        zone_count: 3,
        record_count: 12,
      }),
    ).toBeNull()

    // Unreadable untested connections whose inventory read failed surface Zone list unavailable.
    expect(
      deriveServerIssue({
        id: 's5',
        name: 'Untested failed inventory',
        provider: 'powerdns-authoritative',
        test_status: 'untested',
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
      isAggregate: true,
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

  it('formats metrics freshness in plain language and formats short UTC dates', () => {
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
    expect(formatShortUTCDate('2026-12-07')).toBe('Dec 7')
    expect(formatZoneKindLabel('native')).toBe('Native')
    expect(formatZoneKindLabel('custom')).toBe('Custom')
  })
})
