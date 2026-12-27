import { auditFilterChoiceQueryOptions } from '@/features/audit/queries'
import { describe, expect, it, vi } from 'vite-plus/test'
import {
  actorChoiceValue,
  actorFilters,
  auditChoiceContext,
  auditChoiceOptions,
  collectAuditChoices,
} from './filter-choices'

const user = '11111111-1111-4111-8111-111111111111'
const parent = '22222222-2222-4222-8222-222222222222'

describe('complete independent audit choices', () => {
  it('reads choice cursors to completion and deduplicates stable values', async () => {
    const read = vi
      .fn()
      .mockResolvedValueOnce({
        items: Array.from({ length: 100 }, (_, index) => ({
          value: String(index),
          label: `Choice ${index}`,
        })),
        next_cursor: 'choice-next',
      })
      .mockResolvedValueOnce({
        items: [
          { value: '99', label: 'Repeated' },
          { value: '100', label: 'Last choice' },
        ],
        next_cursor: null,
      })
    const result = await collectAuditChoices(read, new AbortController().signal)
    expect(result).toHaveLength(101)
    expect(read.mock.calls).toEqual([[undefined], ['choice-next']])
    expect(result[99]?.label).toBe('Choice 99')
  })
  for (const mode of [
    'repeated cursor',
    'nonprogress',
    'empty page',
  ] as const) {
    it(`rejects ${mode} without returning a partial catalog`, async () => {
      const read = vi
        .fn()
        .mockResolvedValueOnce({
          items: [{ value: 'one', label: 'One' }],
          next_cursor: 'next',
        })
        .mockResolvedValueOnce({
          items:
            mode === 'empty page'
              ? []
              : [
                  {
                    value: mode === 'repeated cursor' ? 'two' : 'one',
                    label: 'One',
                  },
                ],
          next_cursor: mode === 'repeated cursor' ? 'next' : 'another',
        })
      await expect(
        collectAuditChoices(read, new AbortController().signal),
      ).rejects.toThrow('could not be completed')
      expect(read).toHaveBeenCalledTimes(2)
    })
  }
  it('aborts before consuming obsolete choices or requesting another page', async () => {
    const controller = new AbortController()
    const read = vi.fn().mockImplementation(async () => {
      controller.abort()
      return { items: [{ value: 'one', label: 'One' }], next_cursor: 'next' }
    })
    await expect(collectAuditChoices(read, controller.signal)).rejects.toThrow()
    expect(read).toHaveBeenCalledTimes(1)
  })
  it('keys choices by scope and other filters, excluding their own dimension and event page size', () => {
    const environmentId = 'alpha'
    const filters = {
      actor: user,
      actorKind: 'user',
      action: 'environment.update',
      parent: `fixture:${parent}`,
      status: 'failed',
      query: 'needle',
      limit: 20,
    } as const
    expect(
      auditFilterChoiceQueryOptions(environmentId, 'actor', filters).queryKey,
    ).toEqual(
      auditFilterChoiceQueryOptions(environmentId, 'actor', {
        ...filters,
        actor: parent,
        actorKind: 'service_account',
        limit: 100,
      }).queryKey,
    )
    expect(
      auditFilterChoiceQueryOptions(environmentId, 'actor', filters).queryKey,
    ).not.toEqual(
      auditFilterChoiceQueryOptions(environmentId, 'actor', {
        ...filters,
        action: 'environment.delete',
      }).queryKey,
    )
    expect(auditChoiceContext(filters, 'status')).not.toHaveProperty('status')
    expect(auditChoiceContext(filters, 'actor')).not.toHaveProperty('actorKind')
    expect(auditChoiceContext(filters, 'parent')).not.toHaveProperty('parent')
  })
})

describe('historical actor identities and retained selections', () => {
  it('decodes typed actor identities and kind-only filters', () => {
    expect(actorFilters(`user:${user}`)).toEqual({
      actor: user,
      actorKind: 'user',
    })
    expect(actorFilters(user)).toEqual({})
    expect(actorFilters(user, 'user')).toEqual({
      actor: user,
      actorKind: 'user',
    })
    expect(actorFilters('system')).toEqual({ actorKind: 'system' })
    expect(actorFilters(undefined, 'system')).toEqual({ actorKind: 'system' })
    expect(actorChoiceValue(actorFilters(undefined, 'user'))).toBe('kind:user')
    expect(actorFilters('kind:user')).toEqual({ actorKind: 'user' })
  })
  it('retains a selected actor excluded by context and disambiguates same historical labels', () => {
    const options = auditChoiceOptions(
      [
        { value: `service_account:${parent}`, label: 'Same name' },
        { value: `user:${user}`, label: 'Same name' },
      ],
      'actor',
      'system',
      'All actors',
    )
    expect(options.map((option) => option.value)).toEqual([
      'all',
      `service_account:${parent}`,
      `user:${user}`,
      'system',
    ])
    expect(options[1]?.label).toBe('Same name · Service account')
    expect(options[2]?.label).toBe('Same name · User')
    expect(options[3]?.label).toBe('System')
  })
  it('sorts labels after collecting and preserves result order', () => {
    expect(
      auditChoiceOptions(
        [
          { value: 'z', label: 'Alpha' },
          { value: 'a', label: 'Zulu' },
        ],
        'parent',
        'all',
        'All',
      ).map((option) => option.value),
    ).toEqual(['all', 'z', 'a'])
    expect(
      auditChoiceOptions(
        [
          { value: 'failed', label: 'failed' },
          { value: 'started', label: 'started' },
          { value: 'succeeded', label: 'succeeded' },
        ],
        'status',
        'all',
        'All',
      ).map((option) => option.label),
    ).toEqual(['All', 'Started', 'Succeeded', 'Failed'])
  })
  it('numbers colliding readable labels without changing stable choice values', () => {
    expect(
      auditChoiceOptions(
        [
          { value: 'second', label: 'Primary' },
          { value: 'unique', label: 'Other' },
          { value: 'first', label: 'Primary' },
        ],
        'parent',
        'all',
        'All parents',
      ),
    ).toEqual([
      { value: 'all', label: 'All parents' },
      { value: 'unique', label: 'Other' },
      { value: 'first', label: 'Primary · 1' },
      { value: 'second', label: 'Primary · 2' },
    ])
  })
  it('keeps the aggregate choice distinct from parent names and their numbered labels', () => {
    const options = auditChoiceOptions(
      [
        { value: 'aggregate-name', label: 'All parents' },
        { value: 'numbered-name', label: 'All parents · 1' },
      ],
      'parent',
      'aggregate-name',
      'All parents',
    )

    expect(options[0]).toEqual({ value: 'all', label: 'All parents' })
    expect(new Set(options.map((option) => option.label)).size).toBe(3)
    expect(
      options.find((option) => option.value === 'numbered-name')?.label,
    ).toBe('All parents · 1')
    expect(options.map((option) => option.value)).toEqual([
      'all',
      'aggregate-name',
      'numbered-name',
    ])
  })
})
