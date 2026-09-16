// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vite-plus/test'

import { ErrorState } from './error-state'

afterEach(cleanup)

describe('ErrorState', () => {
  it('renders contextual failures through the shared notice treatment', () => {
    render(
      <ErrorState
        title="Environments could not be loaded"
        description="The environment service is unavailable."
      />,
    )

    expect(document.title).toBe('Error – Izena')
    expect(
      screen.getByRole('heading', { name: 'Unable to continue' }),
    ).toBeVisible()
    expect(
      screen.getByRole('heading', { name: 'Environments could not be loaded' }),
    ).toBeVisible()
    expect(screen.getByRole('alert')).toHaveTextContent(
      'The environment service is unavailable.',
    )
  })
})
