// @vitest-environment jsdom

import { applicationName } from '@/lib/product-fixture'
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

    const status = screen.getByRole('status')
    expect(screen.getByRole('main')).toContainElement(status)
    expect(status).toHaveTextContent(/^Loading…$/)
    expect(
      screen.queryByText(new RegExp(`^${applicationName}$`, 'i')),
    ).not.toBeInTheDocument()
  })

  it('keeps standalone initialization in the authentication frame', () => {
    vi.mocked(useMatches).mockReturnValue(false as never)
    render(<ApplicationPending />)

    const status = screen.getByRole('status')
    expect(status).toHaveTextContent(`Starting ${applicationName}…`)
    expect(status.closest('[aria-busy="true"]')).not.toBeNull()
    expect(screen.getByRole('banner')).toBeVisible()
    expect(screen.getAllByRole('main')).toHaveLength(1)
  })
})
