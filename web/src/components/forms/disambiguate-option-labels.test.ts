import { describe, expect, it } from 'vite-plus/test'
import { disambiguateOptionLabels } from './disambiguate-option-labels'

describe('disambiguateOptionLabels', () => {
  it('keeps existing and generated labels distinct without changing option identities', () => {
    const options = [
      { value: 'first', label: 'Primary DNS', group: 'Production' },
      { value: 'second', label: 'Primary DNS', group: 'Staging' },
      { value: 'numbered-first', label: 'Primary DNS · 1' },
      { value: 'numbered-second', label: 'Primary DNS · 1' },
      { value: 'nested', label: 'Primary DNS · 1 · 1' },
    ]
    const original = structuredClone(options)
    const result = disambiguateOptionLabels(options)

    expect(new Set(result.map((option) => option.label)).size).toBe(
      options.length,
    )
    expect(result.map(({ label: _label, ...option }) => option)).toEqual(
      options.map(({ label: _label, ...option }) => option),
    )
    expect(result.at(-1)).toEqual(options.at(-1))
    expect(options).toEqual(original)
  })
})
