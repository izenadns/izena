// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vite-plus/test'

import { FieldShell } from './field-shell'

afterEach(cleanup)

describe('FieldShell', () => {
  it('keeps the label, control, messages, and invalid state linked', () => {
    render(
      <FieldShell
        fieldId="server-name"
        label="Server name"
        description="Shown in the server list."
        error="Enter a name."
      >
        <input
          id="server-name"
          aria-describedby="server-name-description server-name-error"
        />
      </FieldShell>,
    )

    expect(screen.getByLabelText('Server name')).toHaveAttribute(
      'id',
      'server-name',
    )
    expect(screen.getByText('Shown in the server list.')).toHaveAttribute(
      'id',
      'server-name-description',
    )
    expect(screen.getByRole('alert')).toHaveAttribute('id', 'server-name-error')
    expect(screen.getByText('Server name').parentElement).toHaveAttribute(
      'data-invalid',
      'true',
    )
  })
})
