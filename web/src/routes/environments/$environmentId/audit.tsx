import { createFileRoute } from '@tanstack/react-router'

import { EnvironmentAuditPage } from '@/features/audit/pages/environment-audit-page'
import { parseAuditSearch } from '@/features/audit/search'
import { getDocumentTitle } from '@/lib/routing/document-title'

export const Route = createFileRoute('/environments/$environmentId/audit')({
  head: () => ({ meta: [{ title: getDocumentTitle('Audit') }] }),
  validateSearch: parseAuditSearch,
  component: EnvironmentAuditRoute,
})

function EnvironmentAuditRoute() {
  const { environmentId } = Route.useParams()
  const search = Route.useSearch()
  const navigate = Route.useNavigate()

  return (
    <EnvironmentAuditPage
      environmentId={environmentId}
      search={search}
      onSearchChange={(next) =>
        void navigate({
          search: next,
          replace: true,
        })
      }
    />
  )
}
