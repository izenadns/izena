import { EnvironmentAccessPage } from '@/features/access/pages/environment-access-page'
import {
  accessSearchDefaults,
  parseAccessSearch,
} from '@/features/access/search'
import { getDocumentTitle } from '@/lib/routing/document-title'
import {
  createFileRoute,
  stripSearchParams,
  type SearchSchemaInput,
} from '@tanstack/react-router'

export const Route = createFileRoute('/environments/$environmentId/access')({
  head: () => ({ meta: [{ title: getDocumentTitle('Access') }] }),
  validateSearch: (search: Record<string, unknown> & SearchSchemaInput) =>
    parseAccessSearch(search),
  search: { middlewares: [stripSearchParams(accessSearchDefaults)] },
  component: ListRoute,
})
function ListRoute() {
  const search = Route.useSearch()
  const navigate = Route.useNavigate()
  const { environmentId } = Route.useParams()
  return (
    <EnvironmentAccessPage
      environmentId={environmentId}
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
