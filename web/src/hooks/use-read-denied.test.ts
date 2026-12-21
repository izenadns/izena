// @vitest-environment jsdom
import { renderHook } from '@testing-library/react'
import { expect, it } from 'vite-plus/test'
import { ApiError } from '@/lib/api/errors'
import { useReadDenied } from './use-read-denied'

it('keeps denied data hidden through a failed retry until a read succeeds', () => {
  const { result, rerender, unmount } = renderHook(
    (status: number) =>
      useReadDenied({
        error: status === 200 ? null : new ApiError(status, null),
        isSuccess: status === 200,
      }),
    { initialProps: 200 },
  )
  expect(result.current).toBe(false)
  rerender(403)
  expect(result.current).toBe(true)
  rerender(503)
  expect(result.current).toBe(true)
  rerender(200)
  expect(result.current).toBe(false)
  unmount()
})
