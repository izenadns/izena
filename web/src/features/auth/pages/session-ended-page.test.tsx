// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vite-plus/test'

import { SessionEndedPage } from './session-ended-page'

afterEach(cleanup)

describe('SessionEndedPage', () => {
  it('does not send a successful sign-in back to a signed-out screen', () => {
    render(
      <SessionEndedPage
        reason="expired"
        returnTo="/session/ended?reason=signed_out&redirect=%2F"
      />,
    )
    expect(screen.getByRole('link', { name: 'Sign in again' })).toHaveAttribute(
      'href',
      '/auth/login?return_to=%2F',
    )
  })
  it('renders the signed-out confirmation and returns to the Dex entry', () => {
    render(<SessionEndedPage reason="signed_out" returnTo="/environments" />)

    expect(
      screen.getByRole('heading', { name: 'Signed out' }),
    ).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Sign in again' })).toHaveAttribute(
      'href',
      '/auth/login?return_to=%2Fenvironments',
    )
  })

  it('offers retry after an authentication failure', () => {
    render(<SessionEndedPage reason="authentication_failed" returnTo="/" />)

    expect(
      screen.getByRole('heading', { name: 'Sign-in failed' }),
    ).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Try again' })).toHaveAttribute(
      'href',
      '/auth/login?return_to=%2F',
    )
  })
})
