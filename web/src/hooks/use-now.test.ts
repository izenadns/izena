// @vitest-environment jsdom

import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { useNow } from './use-now'

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('useNow', () => {
  it('ticks at the requested interval and cleans up its timer on unmount', () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-08T00:00:00Z'))

    const { result, unmount } = renderHook(() => useNow(30_000))
    expect(result.current).toBe(Date.parse('2026-12-08T00:00:00Z'))

    act(() => {
      vi.advanceTimersByTime(30_000)
    })
    expect(result.current).toBe(Date.parse('2026-12-08T00:00:30Z'))

    unmount()
    expect(vi.getTimerCount()).toBe(0)
  })
})
