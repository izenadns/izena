import { describe, expect, it } from 'vite-plus/test'

import {
  isManagedRRType,
  rrCategory,
  rrColor,
  rrTypeIdentity,
} from './record-types'

describe('record taxonomy', () => {
  it.each([
    ['A6', 'address'],
    [' alias ', 'alias'],
    ['DSYNC', 'authority'],
    ['AMTRELAY', 'service'],
    ['MAILB', 'mail'],
    ['CDS', 'security'],
    ['CDNSKEY', 'security'],
    ['NSEC3PARAM', 'security'],
    ['WALLET', 'metadata'],
    ['LOC', 'location'],
    ['*', 'meta'],
    ['LUA', 'dynamic'],
  ])('classifies %s using its documented category', (type, category) => {
    expect(rrCategory(type)).toBe(category)
    expect(rrColor(type)).toBe(`var(--record-${category})`)
  })

  it.each(['TYPE6', 'TYPE65400', 'UNASSIGNED'])(
    '%s keeps the unknown fallback',
    (type) => {
      expect(rrCategory(type)).toBe('unknown')
      expect(rrColor(type)).toBe('var(--record-unknown)')
    },
  )
})

describe('managed record types', () => {
  it.each(['TYPE6', 'type0006', 'TYPE48'])(
    '%s cannot bypass provider-managed record protection',
    (type) => {
      expect(isManagedRRType(type, ['DNSKEY', 'DS', 'RRSIG', 'NSEC3'])).toBe(
        true,
      )
    },
  )

  it('keeps private numeric types editable', () => {
    expect(isManagedRRType('TYPE65280', ['DNSKEY'])).toBe(false)
  })
})

describe('record type identity', () => {
  it.each([
    ['TYPE1', 'A'],
    [' type0001 ', 'A'],
    ['TYPE6', 'SOA'],
    ['TYPE48', 'DNSKEY'],
    ['TYPE65400', 'TYPE65400'],
    ['TYPE65401', 'TYPE65401'],
    ['TYPE65402', 'TYPE65402'],
    ['TYPE065280', 'TYPE65280'],
    ['TYPE65280', 'TYPE65280'],
    ['TYPE65536', 'TYPE65536'],
    ['TYPEBOGUS', 'TYPEBOGUS'],
    [' a ', 'A'],
  ])('%s identifies %s for mutation checks', (type, identity) => {
    expect(rrTypeIdentity(type)).toBe(identity)
  })
})
