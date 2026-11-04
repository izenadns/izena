// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { useMatches } from '@tanstack/react-router'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { ApplicationPending } from './route-boundaries'

vi.mock('@tanstack/react-router', () => ({
  useMatches: vi.fn(),
  useRouter: vi.fn(),
}))

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

describe('application pending boundary', () => {
  it('announces in-page loading without adding authentication chrome or another main landmark', () => {
    vi.mocked(useMatches).mockReturnValue(true as never)
    render(
      <main>
        <ApplicationPending />
      </main>,
    )

    expect(screen.getByRole('status')).toHaveTextContent('Loading…')
    expect(screen.queryByText('IZENA')).not.toBeInTheDocument()
    expect(screen.getAllByRole('main')).toHaveLength(1)
    expect(screen.queryByText('Starting Izena')).not.toBeInTheDocument()
  })

  it('keeps standalone initialization in the authentication frame', () => {
    vi.mocked(useMatches).mockReturnValue(false as never)
    render(<ApplicationPending />)

    expect(screen.getByRole('status')).toHaveTextContent('Starting Izena…')
    expect(screen.getByRole('banner')).toBeVisible()
    expect(screen.getAllByRole('main')).toHaveLength(1)
  })
})
