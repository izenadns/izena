import { sanitizeLocalRedirect } from '@/lib/routing/navigation'
import { describe, expect, it } from 'vite-plus/test'
import { sanitizePostAuthRedirect } from './navigation'

describe('post-authentication destinations', () => {
  it.each([
    '/session/ended?reason=signed_out&redirect=%2F',
    '/auth/login',
    '/session/password-change',
    '/environments/../session/ended',
    '/%73ession/ended',
    '/session',
    '/auth',
    '/auth/%6cogin',
    '//outside.example',
  ])('returns to the application for %s', (value) => {
    expect(sanitizePostAuthRedirect(value)).toBe('/')
  })

  it('retains a valid product deep link', () => {
    expect(
      sanitizePostAuthRedirect('/environments/one/zones?zone=example.test.'),
    ).toBe('/environments/one/zones?zone=example.test.')
  })
})

describe('routing helpers', () => {
  it('redirects local paths only', () => {
    expect(sanitizeLocalRedirect('/environments/example')).toBe(
      '/environments/example',
    )
    expect(sanitizeLocalRedirect('/environments/example/access#details')).toBe(
      '/environments/example/access#details',
    )
    expect(sanitizeLocalRedirect('https://evil.example')).toBe('/')
    expect(sanitizeLocalRedirect('//evil.example')).toBe('/')
    expect(sanitizeLocalRedirect('/\\evil.example')).toBe('/')
  })
})
