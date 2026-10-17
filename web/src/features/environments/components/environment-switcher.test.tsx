// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import '@testing-library/jest-dom/vitest'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

vi.mock('@tanstack/react-router', () => ({
  Link: ({
    children,
    to,
    ...props
  }: { children: ReactNode; to: unknown } & Record<string, unknown>) => (
    <a {...props} href={String(to)}>
      {children}
    </a>
  ),
}))

import type { EnvironmentSummary } from '../context'
import { EnvironmentSwitcher } from './environment-switcher'

afterEach(cleanup)

const environments: EnvironmentSummary[] = [
  { id: 'environment-a', name: 'Alpha', role: 'owner' },
  { id: 'environment-b', name: 'Beta', role: 'viewer' },
]

describe('EnvironmentSwitcher', () => {
  it('opens the environment list and selects another environment', async () => {
    const user = userEvent.setup()
    const selectEnvironment = vi.fn().mockResolvedValue(undefined)
    render(
      <EnvironmentSwitcher
        environments={environments}
        selectedEnvironmentId="environment-a"
        selectEnvironment={selectEnvironment}
      />,
    )

    await user.click(screen.getByRole('button', { name: /environment/i }))
    expect(
      screen.queryByText('Operational environments'),
    ).not.toBeInTheDocument()
    expect(screen.getByText('Beta')).toBeInTheDocument()
    expect(screen.queryByText('viewer')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /beta/i }))
    expect(selectEnvironment).toHaveBeenCalledWith('environment-b')
    expect(
      screen.queryByRole('button', { name: /beta/i }),
    ).not.toBeInTheDocument()
  })

  it('shows the environments page in the menu with a single environment', async () => {
    const user = userEvent.setup()
    render(
      <EnvironmentSwitcher
        environments={[environments[0]!]}
        selectedEnvironmentId="environment-a"
        selectEnvironment={vi.fn().mockResolvedValue(undefined)}
      />,
    )

    expect(screen.getByText('Alpha')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /environment/i }))
    expect(
      screen.getByRole('link', { name: 'Manage environments' }),
    ).toHaveAttribute('href', '/environments')
    await user.click(screen.getByRole('link', { name: 'Manage environments' }))
    expect(
      screen.queryByRole('link', { name: 'Manage environments' }),
    ).not.toBeInTheDocument()
  })
})
