// @vitest-environment jsdom

import { applicationName } from '@/lib/product-fixture'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { AuthErrorPage } from './auth-error-page'

afterEach(cleanup)

describe('AuthErrorPage', () => {
  it('renders supplied failure copy and exposes only the supplied retry', () => {
    const retry = vi.fn()
    render(
      <AuthErrorPage
        title="Custom failure title"
        noticeTitle="Dependency unavailable"
        description="The dependency reported a concrete failure."
        retryLabel="Try again"
        onRetry={retry}
      />,
    )

    expect(document.title).toBe(`Error – ${applicationName}`)
    expect(
      screen.getByRole('heading', { name: 'Custom failure title' }),
    ).toBeVisible()
    expect(
      screen.getByText('Dependency unavailable', { exact: true }),
    ).toBeVisible()
    expect(
      screen.getByText('The dependency reported a concrete failure.', {
        exact: true,
      }),
    ).toBeVisible()
    expect(screen.getAllByRole('button')).toHaveLength(1)
    const button = screen.getByRole('button', { name: 'Try again' })
    expect(button).toBeVisible()
    fireEvent.click(button)
    expect(retry).toHaveBeenCalledOnce()
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })
})
