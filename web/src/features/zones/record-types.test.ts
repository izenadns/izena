import { expect, it } from 'vite-plus/test'

import { isManagedRRType, rrCategory, rrTypeIdentity } from './record-types'

it('normalizes named filters but leaves numeric types in Other', () => {
  expect([' alias ', 'CNAME'].map(rrCategory)).toEqual(['alias', 'alias'])
  expect(['TXT', 'LOC', 'LUA'].map(rrCategory)).toEqual([
    'metadata',
    'location',
    'dynamic',
  ])
  expect(rrCategory('*')).toBe('meta')
  expect(rrCategory('TYPE6')).toBe('unknown')
})

it('protects the SOA and provider-managed records under either spelling', () => {
  expect(isManagedRRType(' type0006 ', [])).toBe(true)
  expect(isManagedRRType('TYPE48', ['DNSKEY'])).toBe(true)
  expect(isManagedRRType('dnskey', ['TYPE48'])).toBe(true)
  expect(isManagedRRType('TYPE65280', ['DNSKEY'])).toBe(false)
})

it('matches equivalent owners by DNS type without conflating private or invalid codes', () => {
  expect(rrTypeIdentity(' type0001 ')).toBe('A')
  expect(rrTypeIdentity('TYPE065280')).toBe('TYPE65280')
  expect(rrTypeIdentity('TYPE65400')).not.toBe(rrTypeIdentity('TYPE65401'))
  expect(rrTypeIdentity('TYPE065536')).toBe('TYPE065536')
})
