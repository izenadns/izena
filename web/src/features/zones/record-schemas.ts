import type { Zone } from './api'
import { isManagedRRType, rrTypeIdentity } from './record-types'

type RRFieldKind = 'text' | 'number' | 'select'

type RRField = {
  key: string
  label: string
  kind: RRFieldKind
  quoted?: boolean
  rest?: boolean
  options?: readonly string[]
  placeholder?: string
  max?: number
  optional?: boolean
  hidden?: boolean
  initialValue?: string
}

type RRSchema = {
  fields: readonly RRField[]
  single?: boolean
  note?: string
}

const number = (
  key: string,
  label: string,
  max: number,
  placeholder = '0',
): RRField => ({
  key,
  label,
  kind: 'number',
  placeholder,
  max,
})

const name = (key: string, label: string): RRField => ({
  key,
  label,
  kind: 'text',
  placeholder: 'host.example.',
})

const raw: RRSchema = {
  fields: [
    {
      key: 'content',
      label: 'Presentation-format content',
      kind: 'text',
      rest: true,
      placeholder: 'value exactly as the provider stores it',
    },
  ],
  note: 'This type is not in the structured editor yet; the value is sent verbatim.',
}

const serviceBinding: RRSchema = {
  fields: [
    number('priority', 'Priority', 65535, '1'),
    name('target', 'Server'),
    {
      key: 'params',
      label: 'Service parameters',
      kind: 'text',
      rest: true,
      optional: true,
      placeholder: 'alpn=h2',
    },
  ],
}

const rrSchemas: Record<string, RRSchema> = {
  A: {
    fields: [
      {
        key: 'address',
        label: 'IPv4 address',
        kind: 'text',
        placeholder: '192.0.2.10',
      },
    ],
  },
  AAAA: {
    fields: [
      {
        key: 'address',
        label: 'IPv6 address',
        kind: 'text',
        placeholder: '2001:db8::10',
      },
    ],
  },
  CNAME: { fields: [name('target', 'Canonical name')] },
  DNAME: { fields: [name('target', 'Delegation name')] },
  PTR: { fields: [name('target', 'Pointer name')] },
  NS: { fields: [name('target', 'Nameserver')] },
  MX: {
    fields: [
      number('preference', 'Preference', 65535, '10'),
      name('exchange', 'Mail exchanger'),
    ],
  },
  SRV: {
    fields: [
      number('priority', 'Priority', 65535, '10'),
      number('weight', 'Weight', 65535),
      number('port', 'Port', 65535, '443'),
      name('target', 'Server'),
    ],
  },
  TXT: {
    fields: [
      {
        key: 'text',
        label: 'Text value',
        kind: 'text' as const,
        quoted: true,
        optional: true,
        rest: true,
        placeholder: 'verification=…',
      },
    ],
  },
  CAA: {
    fields: [
      number('flags', 'Flags', 255),
      {
        key: 'tag',
        label: 'Tag',
        kind: 'select',
        options: ['issue', 'issuewild', 'iodef'],
      },
      {
        key: 'value',
        label: 'Value',
        kind: 'text',
        quoted: true,
        optional: true,
        rest: true,
        placeholder: 'letsencrypt.org',
      },
    ],
  },
  SOA: {
    single: true,
    fields: [
      name('mname', 'Primary nameserver'),
      name('rname', 'Responsible mailbox'),
      {
        ...number('serial', 'Serial', 4_294_967_295),
        hidden: true,
        initialValue: '0',
      },
      number('refresh', 'Refresh', 4_294_967_295, '10800'),
      number('retry', 'Retry', 4_294_967_295, '3600'),
      number('expire', 'Expire', 4_294_967_295, '604800'),
      number('minimum', 'Negative TTL', 4_294_967_295, '3600'),
    ],
  },
  NAPTR: {
    fields: [
      number('order', 'Order', 65535, '100'),
      number('preference', 'Preference', 65535, '10'),
      {
        key: 'flags',
        label: 'Flags',
        kind: 'text',
        quoted: true,
        optional: true,
        placeholder: 'U',
      },
      {
        key: 'service',
        label: 'Service',
        kind: 'text',
        quoted: true,
        optional: true,
        placeholder: 'SIP+D2U',
      },
      {
        key: 'regexp',
        label: 'Regexp',
        kind: 'text',
        quoted: true,
        optional: true,
        placeholder: '!^.*$!…!',
      },
      name('replacement', 'Replacement'),
    ],
  },
  SVCB: serviceBinding,
  HTTPS: serviceBinding,
  URI: {
    fields: [
      number('priority', 'Priority', 65535, '10'),
      number('weight', 'Weight', 65535, '1'),
      {
        key: 'uri',
        label: 'Server URI',
        kind: 'text',
        quoted: true,
        rest: true,
        placeholder: 'https://example.com/',
      },
    ],
  },
  TLSA: {
    fields: [
      {
        key: 'usage',
        label: 'Usage',
        kind: 'select',
        options: ['0', '1', '2', '3'],
      },
      {
        key: 'selector',
        label: 'Selector',
        kind: 'select',
        options: ['0', '1'],
      },
      {
        key: 'matching',
        label: 'Matching type',
        kind: 'select',
        options: ['0', '1', '2'],
      },
      {
        key: 'data',
        label: 'Association data',
        kind: 'text',
        rest: true,
        placeholder: 'hexadecimal data',
      },
    ],
  },
  SSHFP: {
    fields: [
      {
        key: 'algorithm',
        label: 'Algorithm',
        kind: 'select',
        options: ['1', '2', '3', '4'],
      },
      {
        key: 'fingerprintType',
        label: 'Fingerprint type',
        kind: 'select',
        options: ['1', '2'],
      },
      {
        key: 'fingerprint',
        label: 'Fingerprint',
        kind: 'text',
        rest: true,
        placeholder: 'hexadecimal fingerprint',
      },
    ],
  },
}

export function supportsRecordCreation(type: string): boolean {
  const identity = rrTypeIdentity(type)
  return identity !== 'SOA' && Object.hasOwn(rrSchemas, identity)
}

export function creatableRecordTypes(capabilities: Zone['capabilities']) {
  return (capabilities?.record_types ?? []).filter(
    (type) =>
      supportsRecordCreation(type) &&
      !isManagedRRType(type, capabilities?.managed_record_types),
  )
}

export function schemaFor(type: string): RRSchema {
  return rrSchemas[type.trim().toUpperCase()] ?? raw
}

export function tokenize(content: string): string[] {
  const values: string[] = []
  let current = ''
  let quoted = false
  let escaped = false
  let started = false
  for (const char of content.trim()) {
    if (escaped) {
      current += char
      escaped = false
      continue
    }
    if (char === '\\') {
      current += char
      escaped = true
      continue
    }
    if (char === '"') {
      quoted = !quoted
      started = true
      continue
    }
    if (!quoted && /\s/.test(char)) {
      if (started || current) values.push(current)
      current = ''
      started = false
      continue
    }
    current += char
    started = true
  }
  if (started || current) values.push(current)
  return values
}

export function parseRecord(
  type: string,
  content: string,
): Record<string, string> {
  const schema = schemaFor(type)
  if (schema.fields.length === 1 && schema.fields[0]?.key === 'content')
    return { content }
  const tokens = tokenize(content)
  return Object.fromEntries(
    schema.fields.map((field, index) => [
      field.key,
      field.rest ? tokens.slice(index).join(' ') : (tokens[index] ?? ''),
    ]),
  )
}

function quote(value: string): string {
  return `"${value.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`
}

export function serializeRecord(
  type: string,
  values: Record<string, string>,
): string {
  const schema = schemaFor(type)
  if (schema.fields.length === 1 && schema.fields[0]?.key === 'content')
    return values.content ?? ''
  return schema.fields
    .map((field) => {
      const value = field.quoted
        ? (values[field.key] ?? '')
        : (values[field.key]?.trim() ?? '')
      return field.quoted ? quote(value) : value
    })
    .join(' ')
    .trimEnd()
}

export function blankRecord(type: string): Record<string, string> {
  const schema = schemaFor(type)
  return Object.fromEntries(
    schema.fields.map((field) => [
      field.key,
      field.initialValue ??
        (field.kind === 'select' ? (field.options?.[0] ?? '') : ''),
    ]),
  )
}

export function recordFieldError(
  type: string,
  values: Record<string, string>,
): { key: string; message: string } | undefined {
  const schema = schemaFor(type)
  for (const field of schema.fields) {
    const value = values[field.key]?.trim() ?? ''
    if (!value && field.optional) continue
    if (!value)
      return { key: field.key, message: `${field.label} is required.` }
    if (field.kind === 'number') {
      const parsed = Number(value)
      if (!/^\d+$/.test(value) || !Number.isSafeInteger(parsed)) {
        return {
          key: field.key,
          message: `${field.label} must be a non-negative integer.`,
        }
      }
      if (field.max !== undefined && parsed > field.max) {
        return { key: field.key, message: `${field.label} is too large.` }
      }
    }
  }
  if (
    type.trim().toUpperCase() === 'NAPTR' &&
    values.regexp &&
    values.replacement?.trim() !== '.'
  ) {
    return {
      key: 'regexp',
      message: 'Regexp and a non-root replacement cannot both be set.',
    }
  }
  return undefined
}
