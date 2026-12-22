import type {
  DNSRecordInputOptions,
  ZoneCapabilities,
  RRsetRecordInput,
  RRset,
  RRsetMemberPatch,
  RRsetReplaceRequest,
  RecordOptionValue,
} from '@/lib/api/openapi.gen'
import { rrTypeIdentity } from './record-types'
import {
  blankRecord,
  parseRecord,
  recordFieldError,
  schemaFor,
  serializeRecord,
  tokenize,
} from './record-schemas'

export type RecordDraft = {
  key: string
  mode: 'structured' | 'raw'
  values: Record<string, string>
  creating: boolean
  options: DNSRecordInputOptions
  original?: { content: string; values: Readonly<Record<string, string>> }
}

export function recordOptions(
  capabilities: ZoneCapabilities | undefined,
  type: string,
  draft: RecordDraft,
) {
  const recordType = rrTypeIdentity(type)
  return (capabilities?.record_options ?? []).flatMap((field) => {
    if (!draft.creating) {
      const value = draft.options[field.key]
      return value === undefined ? [] : [{ field, value }]
    }
    const creation = field.create
    if (
      !creation ||
      (creation.types?.length && !creation.types.includes(recordType)) ||
      creation.exclude_types?.includes(recordType)
    )
      return []
    return [{ field, value: draft.options[field.key] ?? creation.default }]
  })
}

export function updateRecordOption(
  draft: RecordDraft,
  key: string,
  value: RecordOptionValue,
): RecordDraft {
  return { ...draft, options: { ...draft.options, [key]: value } }
}

export function requiresAutomaticTTL(
  capabilities: ZoneCapabilities | undefined,
  type: string,
  drafts: readonly RecordDraft[],
): boolean {
  return drafts.some((draft) =>
    recordOptions(capabilities, type, draft).some(
      ({ field, value }) =>
        field.requires_automatic_ttl !== undefined &&
        value.boolean === field.requires_automatic_ttl,
    ),
  )
}

/** Only use structured fields when the existing presentation round-trips
 * exactly. Escapes, multiple TXT chunks and extensions remain verbatim raw
 * values instead of passing through a partial DNS presentation parser. */
export function recordDraft(
  type: string,
  content = '',
  options: DNSRecordInputOptions = {},
): RecordDraft {
  const schema = schemaFor(type)
  const parsed = parseRecord(type, content)
  const rawSchema =
    schema.fields.length === 1 && schema.fields[0]?.key === 'content'
  const unrepresentableSelect = schema.fields.some(
    (field) =>
      field.kind === 'select' &&
      content !== '' &&
      !field.options?.includes(parsed[field.key] ?? ''),
  )
  const structured =
    !rawSchema &&
    !unrepresentableSelect &&
    (content === '' ||
      (type.trim().toUpperCase() === 'SOA'
        ? tokenize(content).length === schema.fields.length
        : !content.includes('\\') && serializeRecord(type, parsed) === content))
  const values = structured
    ? content === ''
      ? blankRecord(type)
      : parsed
    : { content }
  return {
    key: crypto.randomUUID(),
    mode: structured ? 'structured' : 'raw',
    values,
    creating: content === '',
    options,
    ...(content !== '' ? { original: { content, values } } : {}),
  }
}

export function recordContent(type: string, draft: RecordDraft): string {
  if (
    draft.original &&
    Object.keys(draft.values).length ===
      Object.keys(draft.original.values).length &&
    Object.entries(draft.values).every(
      ([key, value]) => draft.original?.values[key] === value,
    )
  )
    return draft.original.content
  return draft.mode === 'raw'
    ? (draft.values.content ?? '')
    : serializeRecord(type, draft.values)
}

export function recordDraftError(type: string, draft: RecordDraft) {
  return recordFieldError(draft.mode === 'raw' ? '' : type, draft.values)
}

export function validateRecordDrafts(
  type: string,
  drafts: readonly RecordDraft[],
): string | undefined {
  if (!drafts.length) return 'Enter at least one record value.'
  if (schemaFor(type).single && drafts.length !== 1)
    return `${type} requires exactly one value.`
  for (let index = 0; index < drafts.length; index += 1) {
    const error = recordDraftError(type, drafts[index]!)?.message
    if (error) return `Record ${index + 1}: ${error}`
  }
  return undefined
}

export function rawRecordDraft(type: string, draft: RecordDraft): RecordDraft {
  const content = recordContent(type, draft)
  return {
    ...draft,
    mode: 'raw',
    values: { content },
    original: { content, values: { content } },
  }
}

export function recordPayload(
  type: string,
  drafts: readonly RecordDraft[],
  capabilities?: ZoneCapabilities,
): RRsetRecordInput[] {
  return drafts.map((draft) => {
    const options = Object.fromEntries(
      recordOptions(capabilities, type, draft)
        .filter(({ field }) => !field.read_only)
        .map(({ field, value }) => [field.key, value]),
    )
    return {
      content: recordContent(type, draft),
      ...(Object.keys(options).length ? { options } : {}),
    }
  })
}

export function rrsetRequestBytes(
  body: RRsetMemberPatch | RRsetReplaceRequest,
) {
  return new Blob([JSON.stringify(body)]).size
}

/** Track edits by the stable form key. Removing a row must never retarget the next one. */
export function memberPatch(
  base: RRset,
  initial: RecordDraft[],
  drafts: RecordDraft[],
  input: RRsetReplaceRequest,
  capabilities: ZoneCapabilities | undefined,
): RRsetMemberPatch | undefined {
  if (
    !['A', 'AAAA'].includes(base.type) ||
    Boolean(base.automatic_ttl) !== Boolean(input.automatic_ttl) ||
    (!input.automatic_ttl && input.ttl !== base.ttl) ||
    JSON.stringify(input.comments) !== JSON.stringify(base.comments)
  )
    return

  const originalInputs = recordPayload(base.type, initial, capabilities)
  const remaining = new Map(initial.map(({ key }, index) => [key, index]))
  const changes: RRsetMemberPatch['changes'] = []
  drafts.forEach(({ key }, i) => {
    const index = remaining.get(key)
    const replacement = input.records[i]!
    if (index === undefined) {
      changes.push({ replacement })
    } else {
      remaining.delete(key)
      if (JSON.stringify(originalInputs[index]) !== JSON.stringify(replacement))
        changes.push({ original: base.records[index]!, replacement })
    }
  })
  for (const index of remaining.values())
    changes.push({ original: base.records[index]! })
  if (!changes.length || changes.length > 10_000) return
  // The patch includes the original set. Prefer one conditional PUT if
  // only the replacement fits Izena's default request body limit.
  const patch = { base, changes }
  const defaultMaxBytes = 1 << 20
  if (
    rrsetRequestBytes(patch) > defaultMaxBytes &&
    rrsetRequestBytes(input) <= defaultMaxBytes
  )
    return
  return patch
}
