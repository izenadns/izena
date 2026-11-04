import {
  identitySearchDefaults,
  parseIdentitySearch,
} from '@/features/identities/identity-search'
import { IdentitiesPage } from '@/features/identities/pages/identities-page'
import { getDocumentTitle } from '@/lib/routing/document-title'
import {
  createFileRoute,
  stripSearchParams,
  type SearchSchemaInput,
} from '@tanstack/react-router'

export const Route = createFileRoute('/identities')({
  head: () => ({ meta: [{ title: getDocumentTitle('Identities') }] }),
  validateSearch: (search: Record<string, unknown> & SearchSchemaInput) =>
    parseIdentitySearch(search),
  search: { middlewares: [stripSearchParams(identitySearchDefaults)] },
  component: ListRoute,
})
function ListRoute() {
  const search = Route.useSearch()
  const navigate = Route.useNavigate()
  return (
    <IdentitiesPage
      search={search}
      onSearchChange={(patch) =>
        void navigate({
          search: (current) => ({ ...current, ...patch }),
          replace: true,
        })
      }
    />
  )
}
