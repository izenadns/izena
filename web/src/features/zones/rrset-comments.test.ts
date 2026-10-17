import { describe, expect, it } from 'vite-plus/test'

import { commentDraft, commentPayload } from './rrset-comments'

describe('rrset comment drafts', () => {
  it('preserves multiline text, whitespace and attribution when another comment is added or removed', () => {
    const existing = [
      {
        content: '  managed by dns team\nContact the on-call engineer  ',
        account: 'operator',
        modified_at: '2026-01-01T00:00:00Z',
      },
      {
        content: 'ticket-123',
        account: 'automation',
        modified_at: '2026-01-02T00:00:00Z',
      },
      {
        content: 'ticket-123',
        account: 'another-author',
        modified_at: '2026-01-03T00:00:00Z',
      },
    ]
    const drafts = existing.map(commentDraft)
    drafts.splice(1, 1)
    drafts.push({ ...commentDraft(), content: 'New note\nSecond line' })
    expect(commentPayload(drafts, 'now')).toEqual([
      existing[0],
      existing[2],
      {
        content: 'New note\nSecond line',
        account: 'izena-ui',
        modified_at: 'now',
      },
    ])
  })

  it('attributes edited comments without changing identical untouched comments', () => {
    const existing = [
      {
        content: 'managed by dns team',
        account: 'operator',
        modified_at: '2026-01-01T00:00:00Z',
      },
    ]

    const drafts = existing.map(commentDraft)
    drafts.push({ ...commentDraft(existing[0]), content: 'new note' })
    expect(commentPayload(drafts, 'now')).toEqual([
      existing[0],
      { content: 'new note', account: 'izena-ui', modified_at: 'now' },
    ])
  })

  it('preserves original metadata when an edit is reverted', () => {
    const original = {
      content: '',
      account: 'original-author',
      modified_at: '2026-01-01T00:00:00Z',
    }
    const draft = { ...commentDraft(original), content: 'Temporary edit' }
    draft.content = original.content
    expect(commentPayload([draft], 'now')).toEqual([original])
  })
})
