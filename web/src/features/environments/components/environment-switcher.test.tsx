// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import '@testing-library/jest-dom/vitest'
import type { ReactNode } from 'react'
import { afterEach, expect, it, vi } from 'vite-plus/test'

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

it('selects another environment and closes the menu', async () => {
  const user = userEvent.setup()
  const selectEnvironment = vi.fn().mockResolvedValue(undefined)
  render(
    <EnvironmentSwitcher
      environments={environments}
      selectedEnvironmentId="environment-a"
      selectEnvironment={selectEnvironment}
    />,
  )

  await user.click(screen.getByRole('button', { name: /environment.*alpha/i }))
  const beta = screen.getByRole('button', { name: 'Beta' })
  await user.click(beta)
  expect(selectEnvironment).toHaveBeenCalledWith('environment-b')
  expect(beta).not.toBeInTheDocument()
})
