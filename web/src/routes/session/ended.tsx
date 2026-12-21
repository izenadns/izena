import { createFileRoute } from '@tanstack/react-router'

import {
  SessionEndedPage,
  type SessionEndReason,
} from '@/features/auth/pages/session-ended-page'
import { getDocumentTitle } from '@/lib/routing/document-title'
import { sanitizeLocalRedirect } from '@/lib/routing/navigation'

function parseReason(value: unknown): SessionEndReason | undefined {
  return value === 'expired' ||
    value === 'signed_out' ||
    value === 'authentication_failed' ||
    value === 'logout_unconfirmed' ||
    value === 'logout_incomplete'
    ? value
    : undefined
}

export const Route = createFileRoute('/session/ended')({
  staticData: { standalone: true },
  head: () => ({ meta: [{ title: getDocumentTitle('Session ended') }] }),
  validateSearch: (search: Record<string, unknown>) => {
    const reason = parseReason(search.reason)
    return {
      ...(reason ? { reason } : {}),
      redirect: sanitizeLocalRedirect(
        typeof search.redirect === 'string' ? search.redirect : '/',
      ),
    }
  },
  component: SessionEndedRoute,
})

function SessionEndedRoute() {
  const search = Route.useSearch()
  return <SessionEndedPage reason={search.reason} returnTo={search.redirect} />
}
