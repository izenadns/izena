// @vitest-environment jsdom
import { useToast } from '@/components/feedback/use-toast'
import '@testing-library/jest-dom/vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'
import { ToastProvider } from './toast'

function Completion() {
  const notify = useToast()
  return (
    <button
      onClick={() =>
        notify({ title: 'Connection passed', description: 'Primary' })
      }
    >
      Test
    </button>
  )
}
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})
describe('ToastProvider', () => {
  it('announces completion and supports explicit dismissal', () => {
    render(
      <ToastProvider>
        <Completion />
      </ToastProvider>,
    )
    fireEvent.click(screen.getByText('Test'))
    expect(screen.getByRole('status')).toHaveTextContent(
      'Connection passedPrimary',
    )
    fireEvent.click(screen.getByText('Close'))
    expect(screen.queryByText('Connection passed')).toBeNull()
  })
  it('keeps a replacement notification for its own complete interval', () => {
    vi.useFakeTimers()
    render(
      <ToastProvider>
        <Completion />
      </ToastProvider>,
    )
    fireEvent.click(screen.getByText('Test'))
    act(() => {
      vi.advanceTimersByTime(4000)
    })
    fireEvent.click(screen.getByText('Test'))
    act(() => {
      vi.advanceTimersByTime(1000)
    })
    expect(screen.getByText('Connection passed')).toBeVisible()
    act(() => {
      vi.advanceTimersByTime(4000)
    })
    expect(screen.queryByText('Connection passed')).toBeNull()
  })
})
