import { InlineKeyValue } from '@/components/data-display/inline-key-value'
import type { AuditEvent } from '../api'
import {
  auditActorLabel,
  auditDetail,
  auditErrorLabel,
  auditResourceLabel,
} from '../display'

import { auditDetailEntries } from '../details'

function AuditDetails({ details }: { details: Record<string, string> }) {
  const entries = auditDetailEntries(details)
  if (entries.length === 0) return <>No additional details</>

  return (
    <span className="audit-detail-list">
      {entries.map(({ key, value }) => (
        <InlineKeyValue key={key} label={key} value={value} />
      ))}
    </span>
  )
}

export function AuditResourceDetails({ event }: { event: AuditEvent }) {
  const resource = auditResourceLabel(event)
  const error = auditErrorLabel(event)
  const actor = auditActorLabel(event)
  const coreFacts = Object.fromEntries(
    Object.entries({
      event_id: event.id,
      actor_id: event.actor_id !== actor ? event.actor_id : undefined,
      resource_id:
        event.resource_id !== resource ? event.resource_id : undefined,
    }).filter(
      (entry): entry is [string, string] =>
        entry[1] != null && !Object.hasOwn(event.details, entry[0]),
    ),
  )
  const environmentName = event.environment_name
  const zoneName = auditDetail(event, 'zone_name')
  const context = Object.fromEntries(
    [
      [
        environmentName ? 'environment_name' : 'environment_id',
        environmentName ?? event.environment_id,
      ],
      [
        event.server_name ? 'server_name' : 'server_id',
        event.server_name ?? event.server_id,
      ],
      [
        zoneName ? 'zone_name' : 'zone_id',
        zoneName ?? event.zone_id ?? auditDetail(event, 'zone_id'),
      ],
      ['resource_type', event.resource_type],
      [
        resource === event.resource_id && !event.resource_name
          ? 'resource_id'
          : 'resource_name',
        resource,
      ],
    ].filter(
      (entry): entry is [string, string] =>
        typeof entry[1] === 'string' && Boolean(entry[1]),
    ),
  )
  const technicalDetails = Object.fromEntries(
    Object.entries({ ...coreFacts, ...event.details }).filter(
      ([key, value]) => context[key] !== value,
    ),
  )
  return (
    <>
      {error ? (
        <p className="text-error mb-1.5 [overflow-wrap:anywhere]">{error}</p>
      ) : null}
      <div className="flex">
        <AuditDetails details={context} />
      </div>
      <details className="text-text-muted mt-1.5 text-[11px]">
        <summary className="focus-visible:outline-primary-deep w-fit cursor-pointer font-semibold focus-visible:outline-2 focus-visible:outline-offset-2">
          Details
        </summary>
        <div className="mt-2 [overflow-wrap:anywhere]">
          <AuditDetails details={technicalDetails} />
        </div>
      </details>
    </>
  )
}
