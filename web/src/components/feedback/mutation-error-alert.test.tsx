// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, expect, it } from 'vite-plus/test'

import { ApiError } from '@/lib/api/errors'
import { MutationErrorAlert } from './mutation-error-alert'

afterEach(cleanup)

it('shows safe guidance for a transport failure without exposing raw details', () => {
  render(
    <MutationErrorAlert
      failed
      error={new Error('Internal transport detail')}
      title="Request failed"
      fallback="Refresh and try again."
    />,
  )
  expect(screen.getByRole('alert')).toHaveTextContent('Refresh and try again.')
  expect(
    screen.queryByText('Internal transport detail'),
  ).not.toBeInTheDocument()
})

it('retains normalized API guidance and hides errors after recovery', () => {
  const props = {
    failed: true,
    error: new ApiError(403, null),
    title: 'Request failed',
    fallback: 'Refresh and try again.',
  }
  const { rerender } = render(<MutationErrorAlert {...props} />)
  expect(screen.getByRole('alert')).toHaveTextContent(
    'You do not have access to this resource.',
  )
  rerender(<MutationErrorAlert {...props} failed={false} />)
  expect(screen.queryByRole('alert')).not.toBeInTheDocument()
})
