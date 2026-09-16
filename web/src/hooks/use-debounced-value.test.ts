// @vitest-environment jsdom
import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'
import { useDebouncedValue } from './use-debounced-value'

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('useDebouncedValue', () => {
  it('publishes only the latest input after typing stops', () => {
    vi.useFakeTimers()
    const { result, rerender } = renderHook(
      ({ value, delay }) => useDebouncedValue(value, delay),
      {
        initialProps: { value: '', delay: 300 },
      },
    )
    rerender({ value: 'e', delay: 300 })
    act(() => {
      vi.advanceTimersByTime(200)
    })
    rerender({ value: 'example', delay: 300 })
    act(() => {
      vi.advanceTimersByTime(299)
    })
    expect(result.current).toBe('')
    act(() => {
      vi.advanceTimersByTime(1)
    })
    expect(result.current).toBe('example')
  })

  it('reschedules a changed delay and clears pending work on unmount', () => {
    vi.useFakeTimers()
    const { result, rerender, unmount } = renderHook(
      ({ value, delay }) => useDebouncedValue(value, delay),
      { initialProps: { value: 'a', delay: 300 } },
    )
    rerender({ value: 'b', delay: 10 })
    act(() => {
      vi.advanceTimersByTime(10)
    })
    expect(result.current).toBe('b')
    rerender({ value: 'c', delay: 300 })
    unmount()
    expect(vi.getTimerCount()).toBe(0)
  })
})
