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
  disabled: boolean
  original?: { content: string; values: Readonly<Record<string, string>> }
}

/** Only use structured fields when the existing presentation round-trips
 * exactly. Escapes, multiple TXT chunks and extensions remain verbatim raw
 * values instead of passing through a partial DNS presentation parser. */
export function recordDraft(
  type: string,
  content = '',
  disabled = false,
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
    disabled,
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

export function validateRecordDraft(
  type: string,
  draft: RecordDraft,
): string | undefined {
  return recordDraftError(type, draft)?.message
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
    const error = validateRecordDraft(type, drafts[index]!)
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

export function recordPayload(type: string, drafts: readonly RecordDraft[]) {
  return drafts.map((draft) => ({
    content: recordContent(type, draft),
    disabled: draft.disabled,
  }))
}
