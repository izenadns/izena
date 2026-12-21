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
        fieldId="group-name"
        label="Group name"
        description="Shown in the group list."
        error="Enter a name."
      >
        <input
          id="group-name"
          aria-describedby="group-name-description group-name-error"
        />
      </FieldShell>,
    )

    const field = screen.getByRole('textbox', { name: 'Group name' })
    expect(field).toHaveAccessibleDescription(
      'Shown in the group list. Enter a name.',
    )
    expect(screen.getByText('Shown in the group list.')).toHaveAttribute(
      'id',
      'group-name-description',
    )
    expect(screen.getByRole('alert')).toHaveAttribute('id', 'group-name-error')
    expect(screen.getByText('Group name').parentElement).toHaveAttribute(
      'data-invalid',
      'true',
    )
  })
})
