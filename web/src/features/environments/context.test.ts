import { describe, expect, it } from 'vite-plus/test'

import {
  readRememberedEnvironment,
  rememberEnvironmentSelection,
  resolveEnvironmentSelection,
  environmentEntryRoute,
} from '@/features/environments/context'

const environments = [
  { id: 'environment-a', name: 'Alpha', role: 'owner' as const },
  { id: 'environment-b', name: 'Beta', role: 'viewer' as const },
]

describe('environment context', () => {
  it('opens selected-zone-only environments in DNS without inferring an environment role', () => {
    expect(environmentEntryRoute({})).toBe('/environments/$environmentId/zones')
    expect(environmentEntryRoute({ role: 'viewer' })).toBe(
      '/environments/$environmentId',
    )
  })
  it('continues without a preference when browser storage rejects access', () => {
    const denied = () => {
      throw new Error('Storage unavailable')
    }
    expect(() =>
      rememberEnvironmentSelection('environment-a', { setItem: denied }),
    ).not.toThrow()
    expect(readRememberedEnvironment({ getItem: denied })).toBeNull()
  })

  it('falls back when a remembered environment is no longer authorized', () => {
    expect(
      resolveEnvironmentSelection(
        environments,
        'environment-missing',
        'environment-a',
      ),
    ).toBe('environment-a')
    expect(
      resolveEnvironmentSelection(environments, null, 'environment-missing'),
    ).toBe('environment-a')
    expect(
      resolveEnvironmentSelection([], 'environment-a', 'environment-b'),
    ).toBeNull()
  })

  it('stores a navigation preference without making it an authorization input', () => {
    const values = new Map<string, string>()
    const storage = {
      setItem: (key: string, value: string) => values.set(key, value),
      getItem: (key: string) => values.get(key) ?? null,
    }
    rememberEnvironmentSelection('environment-b', storage)
    expect(readRememberedEnvironment(storage)).toBe('environment-b')
  })
})
