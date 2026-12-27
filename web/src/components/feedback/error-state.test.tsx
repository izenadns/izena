// @vitest-environment jsdom

import { applicationName } from '@/lib/product-fixture'
import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vite-plus/test'

import { ErrorState } from './error-state'

afterEach(cleanup)

describe('ErrorState', () => {
  it('renders contextual failures through the shared notice treatment', () => {
    render(
      <ErrorState
        title="Groups could not be loaded"
        description="The identity service is unavailable."
      />,
    )

    expect(document.title).toBe(`Error – ${applicationName}`)
    expect(
      screen.getByRole('heading', { name: 'Unable to continue' }),
    ).toBeVisible()
    expect(
      screen.getByRole('heading', { name: 'Groups could not be loaded' }),
    ).toBeVisible()
    expect(screen.getByRole('alert')).toHaveTextContent(
      'The identity service is unavailable.',
    )
  })
})
