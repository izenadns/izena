// @vitest-environment jsdom

import { cleanup, fireEvent, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, expect, it } from 'vite-plus/test'

import { renderPermissionDraft } from './permission-test-helpers'

afterEach(() => {
  cleanup()
})

it('restores a permission draft after toggling inherited access', () => {
  const { allAccess } = renderPermissionDraft()
  fireEvent.click(allAccess)
  expect(screen.getByRole('combobox', { name: 'Role' })).toBeEnabled()
  fireEvent.click(allAccess)
  expect(screen.queryByRole('combobox', { name: 'Role' })).toBeNull()
  fireEvent.click(allAccess)
  expect(
    screen.getByRole('combobox', { name: 'Environment' }),
  ).toHaveTextContent('Production')
  expect(screen.getByRole('combobox', { name: 'Role' })).toHaveTextContent(
    'Operator',
  )
})
