import { createFileRoute } from '@tanstack/react-router'

import { requirePasswordChangeRoute } from '@/features/auth/guards'
import { PasswordChangePage } from '@/features/auth/pages/password-change-page'
import { getDocumentTitle } from '@/lib/routing/document-title'
import { sanitizeLocalRedirect } from '@/lib/routing/navigation'

export const Route = createFileRoute('/session/password-change')({
  staticData: { standalone: true },
  head: () => ({ meta: [{ title: getDocumentTitle('Change password') }] }),
  validateSearch: (search: Record<string, unknown>) => ({
    redirect: sanitizeLocalRedirect(
      typeof search.redirect === 'string' ? search.redirect : '/',
    ),
  }),
  beforeLoad: requirePasswordChangeRoute,
  component: PasswordChangeRoute,
})

function PasswordChangeRoute() {
  const search = Route.useSearch()
  return <PasswordChangePage returnTo={search.redirect} />
}
