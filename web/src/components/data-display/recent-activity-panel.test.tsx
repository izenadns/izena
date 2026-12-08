// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { RecentActivityPanel } from './recent-activity-panel'

afterEach(cleanup)

describe('RecentActivityPanel', () => {
  it('renders standardized loading, error with retry, empty, and content states', () => {
    const onRetry = vi.fn()
    const { rerender } = render(<RecentActivityPanel isLoading />)
    expect(screen.getByText('Loading activity…')).toBeInTheDocument()

    rerender(<RecentActivityPanel isError onRetry={onRetry} />)
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Activity could not be loaded.',
    )
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(onRetry).toHaveBeenCalledOnce()

    rerender(
      <RecentActivityPanel empty="No recent changes to this resource." />,
    )
    expect(
      screen.getByText('No recent changes to this resource.'),
    ).toBeInTheDocument()

    rerender(
      <RecentActivityPanel isError onRetry={onRetry}>
        Last recorded change
      </RecentActivityPanel>,
    )
    expect(screen.getByText('Last recorded change')).toBeVisible()
    expect(screen.getByRole('status')).toHaveTextContent(
      'Activity refresh failed.',
    )
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(onRetry).toHaveBeenCalledTimes(2)
  })
})
