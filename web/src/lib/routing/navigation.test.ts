import { sanitizeLocalRedirect } from '@/lib/routing/navigation'
import { describe, expect, it } from 'vite-plus/test'
import { sanitizePostAuthRedirect } from './navigation'

describe('post-authentication destinations', () => {
  it.each([
    '/session/ended?reason=signed_out&redirect=%2F',
    '/auth/login',
    '/session/password-change',
    '/identities/../session/ended',
    '/%73ession/ended',
    '/session',
    '/auth',
    '/auth/%6cogin',
    '/api/v1/session',
    '/health/ready',
    '/%2Foutside.example',
    '/%5Coutside.example',
    '/%00',
    '/identities%2F..%2Ftoken',
    '/callback',
    '/static/browser-flow.js',
    '//outside.example',
  ])('returns to the application for %s', (value) => {
    expect(sanitizePostAuthRedirect(value)).toBe('/')
  })

  it('retains a valid product deep link', () => {
    expect(sanitizePostAuthRedirect('/identities?tab=groups')).toBe(
      '/identities?tab=groups',
    )
  })
})

describe('routing helpers', () => {
  it('redirects local paths only', () => {
    expect(sanitizeLocalRedirect('/tokens')).toBe('/tokens')
    expect(sanitizeLocalRedirect('/identities?tab=groups#details')).toBe(
      '/identities?tab=groups#details',
    )
    expect(sanitizeLocalRedirect('https://evil.example')).toBe('/')
    expect(sanitizeLocalRedirect('//evil.example')).toBe('/')
    expect(sanitizeLocalRedirect('/\\evil.example')).toBe('/')
  })
})
