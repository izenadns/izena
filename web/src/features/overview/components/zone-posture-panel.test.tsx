// @vitest-environment jsdom

import '@testing-library/jest-dom/vitest'
import { cleanup, render, screen, within } from '@testing-library/react'
import { afterEach, expect, it } from 'vite-plus/test'
import { ZonePosturePanel } from './zone-posture-panel'

afterEach(cleanup)

it.each([
  { complete: false, signed: 0, unknown: 0, value: '—' },
  { complete: false, signed: 2, unknown: 0, value: '2' },
  { complete: true, signed: 0, unknown: 0, value: '0%' },
  { complete: true, signed: 2, unknown: 1, value: '2' },
])(
  'shows and announces $value signed for $signed signed, $unknown unknown, complete=$complete',
  ({ complete, signed, unknown, value }) => {
    render(
      <ZonePosturePanel
        servers={[]}
        zones={{
          complete,
          dnssec: { signed, unsigned: 5, unknown },
          by_provider: [],
          by_kind: [],
        }}
      />,
    )
    const ring = screen.getByRole('img', { name: /DNSSEC signing state/ })
    expect(within(ring).getByText(value)).toBeVisible()
    expect(screen.getByText(`${value} Signed`)).toBeInTheDocument()
  },
)
