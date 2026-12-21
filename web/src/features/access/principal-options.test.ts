import { describe, expect, it } from 'vite-plus/test'
import { principalOptions } from './principal-options'

describe('grant identity labels', () => {
  it('uses readable names and addresses, retaining stable identity values', () => {
    expect(
      principalOptions([
        {
          principal_kind: 'user',
          principal_id: 'uuid',
          name: 'Avery',
          email: 'avery@example.test',
          status: 'active',
        },
        {
          principal_kind: 'group',
          principal_id: 'group-uuid',
          name: 'Operators',
          status: 'active',
        },
        {
          principal_kind: 'service_account',
          principal_id: 'account-uuid',
          name: 'deployment-pipeline',
          status: 'active',
        },
      ]),
    ).toEqual([
      { value: 'uuid', label: 'Avery · avery@example.test' },
      { value: 'group-uuid', label: 'Operators' },
      { value: 'account-uuid', label: 'deployment-pipeline' },
    ])
  })
  it('disambiguates colliding readable identities with their IDs', () => {
    expect(
      principalOptions(
        ['first', 'second', 'literal'].map((id) => ({
          principal_kind: 'user',
          principal_id: id,
          name:
            id === 'literal' ? 'Avery · avery@example.test · first' : 'Avery',
          email: id === 'literal' ? '' : 'avery@example.test',
          status: 'active',
        })),
      ),
    ).toEqual([
      { value: 'first', label: 'Avery · avery@example.test · first · 2' },
      { value: 'second', label: 'Avery · avery@example.test · second' },
      { value: 'literal', label: 'Avery · avery@example.test · first' },
    ])
  })
})
