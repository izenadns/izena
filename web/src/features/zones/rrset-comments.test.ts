import { expect, it } from 'vite-plus/test'

import { commentDraft, commentPayload } from './rrset-comments'

it('updates attribution only for changed content, even with identical original comments', () => {
  const original = {
    content: 'managed by dns team',
    account: 'operator',
    modified_at: '2026-01-01T00:00:00Z',
  }
  const edited = { ...commentDraft(original), content: 'new note' }
  const untouched = { ...original, account: 'other author' }
  expect(commentPayload([edited, commentDraft(untouched)], 'now')).toEqual([
    { content: 'new note', account: 'izena-ui', modified_at: 'now' },
    untouched,
  ])
})
