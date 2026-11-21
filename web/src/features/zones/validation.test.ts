import { describe, expect, it } from 'vite-plus/test'
import { parseZoneSetting, validateZoneSetting } from './validation'

const field = { key: 'routes', label: 'Routes', required: true }

describe('zone setting validation', () => {
  it('uses the provider field requirement', () => {
    expect(validateZoneSetting(field, ' , ')).toBe('Enter at least one value.')
    expect(
      validateZoneSetting({ ...field, required: false }, ''),
    ).toBeUndefined()
  })

  it('parses lists of provider values', () => {
    expect(parseZoneSetting('a\nb, c')).toEqual(['a', 'b', 'c'])
    expect(validateZoneSetting(field, 'a')).toBeUndefined()
  })
})
