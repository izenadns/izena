// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, expect, it } from 'vite-plus/test'
import { MetadataList } from './metadata-list'

afterEach(cleanup)
it('retains complete technical values in the title', () => {
  const nameserver = 'a.long.nameserver.example.'
  render(
    <MetadataList
      items={[
        {
          label: 'Nameserver',
          value: nameserver,
          technical: true,
          truncate: true,
        },
      ]}
    />,
  )
  expect(screen.getByText(nameserver)).toHaveAttribute('title', nameserver)
})
