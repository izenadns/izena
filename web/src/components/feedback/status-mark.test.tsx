// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vite-plus/test'

import { StatusMark } from './status-mark'

afterEach(cleanup)

describe('StatusMark', () => {
  it('exposes the status label while keeping the marker decorative', () => {
    render(<StatusMark label="Reachable" tone="success" />)

    expect(screen.getByText('Reachable')).toBeVisible()
    expect(
      screen.getByText('Reachable').previousElementSibling,
    ).toHaveAttribute('aria-hidden', 'true')
  })
})
