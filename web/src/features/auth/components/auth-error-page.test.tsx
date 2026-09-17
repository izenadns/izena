// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vite-plus/test'

import { AuthErrorPage } from './auth-error-page'

afterEach(cleanup)

describe('AuthErrorPage', () => {
  it('renders supplied failure copy and exposes only the supplied retry', () => {
    render(
      <AuthErrorPage
        title="Custom failure title"
        noticeTitle="Dependency unavailable"
        description="The dependency reported a concrete failure."
        retryLabel="Try Again"
        onRetry={() => undefined}
      />,
    )

    expect(document.title).toBe('Error – Izena')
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
    expect(screen.getByRole('button', { name: 'Try Again' })).toBeVisible()
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })
})
