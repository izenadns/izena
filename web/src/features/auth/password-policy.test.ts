import { describe, expect, it } from 'vite-plus/test'

import { validatePassword } from './password-policy'

describe('password policy', () => {
  it('uses the configured character bounds', () => {
    const policy = { min_length: 16, max_length: 32 }

    expect(validatePassword('short', policy)).toBe(
      'Use at least 16 characters.',
    )
    expect(validatePassword('a'.repeat(33), policy)).toBe(
      'Use at most 32 characters.',
    )
    expect(validatePassword('a'.repeat(16), policy)).toBeUndefined()
  })

  it('counts unicode code points like the backend', () => {
    const policy = { min_length: 12, max_length: 72 }
    expect(validatePassword('😀'.repeat(12), policy)).toBeUndefined()
    expect(validatePassword('😀'.repeat(19), policy)).toBe(
      'Use a password of at most 72 UTF-8 bytes.',
    )
  })
})
