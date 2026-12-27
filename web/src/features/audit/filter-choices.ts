import { product } from '@/lib/product'
import { disambiguateOptionLabels } from '@/components/forms/disambiguate-option-labels'
import type {
  AuditActorKind,
  AuditChoice,
  AuditChoiceDimension,
  AuditChoicePage,
  AuditFilters,
} from './api'

/** Choice catalogs are complete independently of any event-list pagination. */
export async function collectAuditChoices(
  read: (cursor?: string) => Promise<AuditChoicePage>,
  signal: AbortSignal,
): Promise<AuditChoice[]> {
  const choices = new Map<string, AuditChoice>()
  const cursors = new Set<string>()
  let cursor: string | undefined
  while (true) {
    signal.throwIfAborted()
    const page = await read(cursor)
    signal.throwIfAborted()
    const previousSize = choices.size
    for (const item of page.items)
      if (!choices.has(item.value)) choices.set(item.value, item)
    const next = page.next_cursor
    if (!next) return [...choices.values()]
    if (choices.size === previousSize || cursors.has(next))
      throw new Error(
        'Audit filter choices could not be completed. Retry the filters.',
      )
    cursors.add(next)
    cursor = next
  }
}

export function auditChoiceContext(
  filters: AuditFilters,
  dimension: AuditChoiceDimension,
): AuditFilters {
  const context = { ...filters }
  delete context.limit
  if (dimension === 'actor') {
    delete context.actor
    delete context.actorKind
  }
  if (dimension === 'action') delete context.action
  if (dimension === 'parent') delete context.parent
  if (dimension === 'status') delete context.status
  return context
}

export function actorFilters(
  value: string | undefined,
  kind?: AuditActorKind,
): Pick<AuditFilters, 'actor' | 'actorKind'> {
  if (value === 'system' || kind === 'system') return { actorKind: 'system' }
  if (value === 'kind:user' || value === 'kind:service_account')
    return { actorKind: value.slice(5) as AuditActorKind }
  const match = value?.match(/^(user|service_account):(.+)$/)
  if (match?.[2] && isAuditUuid(match[2]))
    return { actor: match[2], actorKind: match[1] as AuditActorKind }
  return value && isAuditUuid(value) && kind
    ? { actor: value, actorKind: kind }
    : kind
      ? { actorKind: kind }
      : {}
}

export function actorChoiceValue(
  filters: Pick<AuditFilters, 'actor' | 'actorKind'>,
): string {
  if (filters.actorKind === 'system') return 'system'
  return filters.actor
    ? filters.actorKind
      ? `${filters.actorKind}:${filters.actor}`
      : filters.actor
    : filters.actorKind
      ? `kind:${filters.actorKind}`
      : 'all'
}

export function isAuditUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
    value,
  )
}

export function isAuditParent(value: string): boolean {
  const match = /^([a-z][a-z0-9._-]{0,62}):(.+)$/.exec(value)
  return Boolean(match?.[2] && isAuditUuid(match[2]))
}

function auditChoiceLabel(
  choice: AuditChoice,
  dimension: AuditChoiceDimension,
): string {
  if (dimension === 'parent')
    return choice.label === choice.value || isAuditUuid(choice.label)
      ? `${product.audit?.parentLabel ?? 'Parent'} (name unavailable)`
      : choice.label
  if (dimension === 'status')
    return (
      (
        {
          started: 'Started',
          succeeded: 'Succeeded',
          failed: 'Failed',
        } as Record<string, string>
      )[choice.value] ?? choice.label
    )
  if (choice.value === 'system') return 'System'
  if (dimension !== 'actor') return choice.label
  if (choice.value === 'kind:user') return 'All users'
  if (choice.value === 'kind:service_account') return 'All service accounts'
  const [kind, id] = choice.value.split(':')
  if (!id)
    return isAuditUuid(choice.value) ? 'Actor (name unavailable)' : choice.label
  const label = kind === 'service_account' ? 'Service account' : 'User'
  return choice.label === id ||
    choice.label === choice.value ||
    isAuditUuid(choice.label)
    ? `${label} (name unavailable)`
    : `${choice.label} · ${label}`
}

export function auditChoiceOptions(
  choices: readonly AuditChoice[],
  dimension: AuditChoiceDimension,
  selected: string,
  allLabel: string,
) {
  const statusOrder = ['started', 'succeeded', 'failed']
  const sorted = [...choices].sort((a, b) =>
    dimension === 'status'
      ? statusOrder.indexOf(a.value) - statusOrder.indexOf(b.value)
      : a.label.localeCompare(b.label) || a.value.localeCompare(b.value),
  )
  const options = sorted.map((choice) => ({
    value: choice.value,
    label: auditChoiceLabel(choice, dimension),
  }))
  if (
    selected !== 'all' &&
    !options.some((option) => option.value === selected)
  ) {
    options.push({
      value: selected,
      label: auditChoiceLabel({ value: selected, label: selected }, dimension),
    })
  }
  return [
    { value: 'all', label: allLabel },
    ...disambiguateOptionLabels(options, [allLabel]),
  ]
}
