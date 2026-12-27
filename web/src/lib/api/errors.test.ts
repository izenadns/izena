import { describe, expect, it } from 'vite-plus/test'

import { ApiError, normalizeApiError } from '@/lib/api/errors'

describe('api errors', () => {
  it('keeps safe problem details and maps field messages', () => {
    const error = normalizeApiError(
      { status: 400 },
      {
        type: 'https://app.invalid/problems/validation',
        title: 'Validation failed',
        status: 400,
        detail: 'Review the highlighted fields.',
        code: 'validation_failed',
        request_id: 'request-1',
        grants_removed: true,
        errors: [
          {
            code: 'too_short',
            message: 'Use at least 12 characters.',
            field: 'password',
          },
        ],
        secret: 'must not be copied',
      },
    )

    expect(error).toBeInstanceOf(ApiError)
    expect(error.code).toBe('validation_failed')
    expect(error.grantsRemoved).toBe(true)
    expect(error.fieldErrors).toEqual({
      password: 'Use at least 12 characters.',
    })
    expect(error.message).toBe('Review the highlighted fields.')
    expect(JSON.stringify(error)).not.toContain('must not be copied')
  })

  it('uses a safe status message for an unstructured response', () => {
    const error = normalizeApiError(
      { status: 503 },
      { message: 'database password' },
    )
    expect(error.kind).toBe('transient')
    expect(error.grantsRemoved).toBe(false)
    expect(error.message).toContain('temporarily unavailable')
    expect(error.message).not.toContain('database')
  })
})
