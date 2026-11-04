import { ServerLandingPage } from '@/features/servers/pages/server-landing-page'
import {
  parseServerSearch,
  serverSearchDefaults,
} from '@/features/servers/search'
import { getDocumentTitle } from '@/lib/routing/document-title'
import {
  createFileRoute,
  stripSearchParams,
  type SearchSchemaInput,
} from '@tanstack/react-router'

export const Route = createFileRoute('/environments/$environmentId/servers')({
  head: () => ({ meta: [{ title: getDocumentTitle('Servers') }] }),
  validateSearch: (search: Record<string, unknown> & SearchSchemaInput) =>
    parseServerSearch(search),
  search: { middlewares: [stripSearchParams(serverSearchDefaults)] },
  component: ListRoute,
})
function ListRoute() {
  const search = Route.useSearch()
  const navigate = Route.useNavigate()
  return (
    <ServerLandingPage
      onSelectedServerChange={(server) =>
        void navigate({
          search: (current) => {
            const next = { ...current, page: 1 }
            if (server) next.server = server
            else delete next.server
            return next
          },
          replace: true,
        })
      }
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
