// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { ServerActionButtons } from './server-action-buttons'

afterEach(cleanup)

describe('ServerActionButtons', () => {
  it('hides unavailable actions for read-only users', () => {
    const onTest = vi.fn()
    render(
      <ServerActionButtons
        canManage={false}
        testPending={false}
        onTest={onTest}
        onConfigure={vi.fn()}
      />,
    )

    expect(screen.queryByRole('button', { name: 'Test connection' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Configure' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Remove' })).toBeNull()
    expect(onTest).not.toHaveBeenCalled()
  })
})
