import type { RRset } from './api'

type Comment = RRset['comments'][number]

type CommentDraft = {
  key: string
  content: string
  original?: Comment
}

export function commentDraft(comment?: Comment): CommentDraft {
  return {
    key: crypto.randomUUID(),
    content: comment?.content ?? '',
    ...(comment ? { original: comment } : {}),
  }
}

export function commentPayload(
  drafts: readonly CommentDraft[],
  now = new Date().toISOString(),
): RRset['comments'] {
  return drafts.map((draft) =>
    draft.original?.content === draft.content
      ? draft.original
      : { content: draft.content, account: 'izena-ui', modified_at: now },
  )
}
