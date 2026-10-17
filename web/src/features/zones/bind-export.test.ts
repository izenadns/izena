import { describe, expect, it } from 'vite-plus/test'

import type { Zone } from './api'
import { renderBindZone } from './bind-export'

describe('renderBindZone', () => {
  it('renders live RRsets as BIND records and keeps disabled values visible', () => {
    const zone = {
      id: 'example.test.',
      name: 'example.test.',
      kind: 'primary',
      serial: 12,
      rrsets: [
        {
          name: 'www.example.test.',
          type: 'A',
          ttl: 300,
          records: [
            { content: '192.0.2.10', disabled: false },
            { content: '192.0.2.11', disabled: true },
          ],
          comments: [],
        },
      ],
    } satisfies Zone

    expect(renderBindZone(zone)).toContain('$ORIGIN example.test.')
    expect(renderBindZone(zone)).toContain(
      'www.example.test.\t300\tIN\tA\t192.0.2.10',
    )
    expect(renderBindZone(zone)).toContain(
      '; disabled www.example.test.\t300\tIN\tA\t192.0.2.11',
    )
  })
  it('keeps every line of multiline comments inside BIND comments', () => {
    const exported = renderBindZone({
      id: 'example.test.',
      name: 'example.test.',
      kind: 'native',
      rrsets: [
        {
          name: 'example.test.',
          type: 'TXT',
          ttl: 300,
          records: [{ content: '"safe"', disabled: false }],
          comments: [
            {
              content: 'first\r\n$ORIGIN other.test.\nlast\rline',
              account: '',
              modified_at: '2026-01-01T00:00:00Z',
            },
          ],
        },
      ],
    })
    expect(exported).toContain(
      '; first\n; $ORIGIN other.test.\n; last\n; line\n',
    )
    expect(exported.split('\n')).not.toContain('$ORIGIN other.test.')
  })
})
