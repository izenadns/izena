// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vite-plus/test'

import { AuthLoadingState } from './auth-loading-state'

afterEach(cleanup)

describe('AuthLoadingState', () => {
  it('announces application loading', () => {
    const { container, unmount } = render(<AuthLoadingState />)

    expect(document.title).toBe('Loading – Izena')
    expect(container.firstElementChild).toHaveAttribute('aria-busy', 'true')
    expect(
      screen.getByRole('heading', { name: 'Starting Izena' }),
    ).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('Starting Izena…')
    unmount()
    expect(document.head.querySelector('title')).toBeNull()
  })
})
