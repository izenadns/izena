// @vitest-environment jsdom

import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { ConfirmDialog } from './confirm-dialog'

afterEach(cleanup)

describe('ConfirmDialog', () => {
  it('renders the confirmation dialog and pending guard', () => {
    const onConfirm = vi.fn()
    render(
      <ConfirmDialog
        open
        onOpenChange={vi.fn()}
        title="Remove account?"
        content="The definition will be removed."
        confirmLabel="Remove account"
        pending
        onConfirm={onConfirm}
      />,
    )

    expect(screen.getByRole('dialog')).toHaveTextContent('Remove account?')
    expect(screen.getByRole('button', { name: 'Working…' })).toBeDisabled()
    expect(onConfirm).not.toHaveBeenCalled()
  })

  it('keeps an async rejection visible even when its caller supplies no error', async () => {
    const onConfirm = vi.fn().mockRejectedValue(new Error('private detail'))
    render(
      <ConfirmDialog
        open
        onOpenChange={vi.fn()}
        title="Remove account?"
        content="The definition will be removed."
        confirmLabel="Remove account"
        onConfirm={onConfirm}
      />,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Remove account' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'The request could not be completed. Try again.',
    )
    expect(screen.getByRole('dialog')).not.toHaveTextContent('private detail')
    expect(screen.getByRole('button', { name: 'Remove account' })).toBeEnabled()
  })

  it('guards dismissal and repeat confirmation while its promise is pending', async () => {
    let complete!: () => void
    const onConfirm = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          complete = resolve
        }),
    )
    const onOpenChange = vi.fn()
    render(
      <ConfirmDialog
        open
        onOpenChange={onOpenChange}
        title="Remove account?"
        content="The definition will be removed."
        confirmLabel="Remove account"
        onConfirm={onConfirm}
      />,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Remove account' }))
    expect(screen.getByRole('button', { name: 'Working…' })).toBeDisabled()
    fireEvent.click(screen.getByRole('button', { name: 'Working…' }))
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(onOpenChange).not.toHaveBeenCalled()
    expect(onConfirm).toHaveBeenCalledTimes(1)
    complete()
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Remove account' }),
      ).toBeEnabled(),
    )
  })
})
