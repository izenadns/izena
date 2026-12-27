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
  const parentName = event.parent_name ?? auditDetail(event, 'parent_name')
  const itemName = auditDetail(event, 'item_name')
  const context = Object.fromEntries(
    [
      [
        environmentName ? 'environment_name' : 'environment_id',
        environmentName ?? event.environment_id,
      ],
      ['parent_kind', event.parent?.kind ?? auditDetail(event, 'parent_kind')],
      [
        parentName ? 'parent_name' : 'parent_id',
        parentName ?? event.parent?.id ?? auditDetail(event, 'parent_id'),
      ],
      [
        itemName ? 'item_name' : 'item_id',
        itemName ?? event.item_id ?? auditDetail(event, 'item_id'),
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
        <summary className="audit-summary w-fit cursor-pointer font-semibold">
          Details
        </summary>
        <div className="mt-2 [overflow-wrap:anywhere]">
          <AuditDetails details={technicalDetails} />
        </div>
      </details>
    </>
  )
}
