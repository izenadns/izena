import { describe, expect, it } from 'vite-plus/test'
import { ownerNameError, ownerNameForZone } from './rrset-owner-name'

describe('ownerNameForZone', () => {
  it('qualifies relative owners with the zone and one terminal dot', () => {
    expect(ownerNameForZone('example', 'test.')).toBe('example.test.')
    expect(ownerNameForZone('www.example', 'test')).toBe('www.example.test.')
  })

  it('maps the apex marker to the zone name', () => {
    expect(ownerNameForZone('@', 'test.')).toBe('test.')
  })

  it('preserves already absolute owner names', () => {
    expect(ownerNameForZone('example.test.', 'test.')).toBe('example.test.')
  })

  it('rejects absolute names outside the selected zone', () => {
    expect(ownerNameError('example1.', 'testprimary.')).toBe(
      'Absolute owner names must be inside testprimary.',
    )
  })

  it('accepts an absolute owner inside the selected zone', () => {
    expect(
      ownerNameError('example1.testprimary.', 'testprimary.'),
    ).toBeUndefined()
  })
})
