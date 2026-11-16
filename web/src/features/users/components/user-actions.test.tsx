// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'
import { UserActions } from './user-actions'
import type { User } from '../api'

const user: User = {
  id: 'user-id',
  display_name: 'Reviewer',
  email: 'review@example.test',
  identity_provider: 'local',
  status: 'active',
  must_change_password: false,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}
const handlers = () => ({
  onEdit: vi.fn(),
  onResetPassword: vi.fn(),
  onEnable: vi.fn(),
  onDisable: vi.fn(),
  onDelete: vi.fn(),
})
afterEach(cleanup)
describe('user table actions', () => {
  it('retains local editing callbacks and disables pending status mutations', () => {
    const callbacks = handlers()
    render(
      <UserActions
        user={user}
        {...callbacks}
        disablePending
        enablePending={false}
        deletePending={false}
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }))
    fireEvent.click(screen.getByRole('button', { name: 'Reset password' }))
    expect(callbacks.onEdit).toHaveBeenCalledOnce()
    expect(callbacks.onResetPassword).toHaveBeenCalledOnce()
    expect(screen.getByRole('button', { name: 'Disable' })).toBeDisabled()
  })
  it('keeps federated profiles read-only and preserves enabling disabled users', () => {
    const callbacks = handlers()
    render(
      <UserActions
        user={{ ...user, identity_provider: 'oidc', status: 'disabled' }}
        {...callbacks}
        disablePending={false}
        enablePending={false}
        deletePending={false}
      />,
    )
    expect(
      screen.queryByRole('button', { name: 'Edit' }),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Reset password' }),
    ).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Enable' }))
    expect(callbacks.onEnable).toHaveBeenCalledOnce()
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
    expect(callbacks.onDelete).toHaveBeenCalledOnce()
  })
})
