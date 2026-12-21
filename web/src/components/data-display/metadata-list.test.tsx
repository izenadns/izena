// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, expect, it } from 'vite-plus/test'
import { MetadataList } from './metadata-list'

afterEach(cleanup)
it('retains complete technical values in the title', () => {
  const identifier = 'a-long-resource-identifier.example.test'
  render(
    <MetadataList
      items={[
        {
          label: 'Identifier',
          value: identifier,
          technical: true,
          truncate: true,
        },
      ]}
    />,
  )
  expect(screen.getByText(identifier)).toHaveAttribute('title', identifier)
})
