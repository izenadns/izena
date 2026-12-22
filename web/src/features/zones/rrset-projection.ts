import type { RecordRow, RRset, Zone } from './api'
import type { ZoneCapabilities } from '@/lib/api/openapi.gen'

type ZoneRecords = Pick<Zone, 'rrsets' | 'records'> & {
  capabilities?: Pick<ZoneCapabilities, 'record_model'>
}

export type ProjectedRRset =
  | RecordRow
  | (Omit<RRset, 'ttl'> & {
      ttl: number | null
      published: true
    })

/** Present stored and connector-reported public values in one list. */
export function projectZoneRRsets(
  zone: ZoneRecords & Pick<Zone, 'published_rrsets'>,
): ProjectedRRset[] {
  const stored = zoneRecordRows(zone)
  const key = (name: string, type: string, content: string) =>
    JSON.stringify([name.toLowerCase(), type.toUpperCase(), content])
  const seen = new Set(
    stored.flatMap(({ name, type, records }) =>
      records.map(({ content }) => key(name, type, content)),
    ),
  )
  const individual = zone.capabilities?.record_model === 'records'
  const published = (zone.published_rrsets ?? []).flatMap(
    ({ name, type, ttl, records }) => {
      const values = records.flatMap((content) => {
        const identity = key(name, type, content)
        if (seen.has(identity)) return []
        seen.add(identity)
        return [{ content }]
      })
      if (!values.length) return []
      if (individual) {
        return values.map((value) => ({
          name,
          type,
          ttl: ttl ?? null,
          records: [value],
          comments: [],
          published: true as const,
        }))
      }
      return [
        {
          name,
          type,
          ttl: ttl ?? null,
          records: values,
          comments: [],
          published: true as const,
        },
      ]
    },
  )
  return [...stored, ...published]
}

export function countRecordValues(rows: ProjectedRRset[]): number {
  return rows.reduce((total, row) => total + row.records.length, 0)
}

/** The workbench presents each individual record as its own one-value row. */
export function zoneRecordRows(zone: ZoneRecords): RecordRow[] {
  const model = zone.capabilities?.record_model
  if (model === 'rrsets') return zone.rrsets
  if (model !== 'records') return []
  return (zone.records ?? []).map((record) => ({
    recordId: record.id,
    ...(record.resource_version
      ? { resource_version: record.resource_version }
      : {}),
    name: record.name,
    type: record.type,
    ttl: record.ttl,
    ...(record.automatic_ttl ? { automatic_ttl: true } : {}),
    records: [
      {
        content: record.content,
        ...(record.disabled !== undefined ? { disabled: record.disabled } : {}),
        ...(record.options ? { options: record.options } : {}),
      },
    ],
    comments: record.comments,
  }))
}
