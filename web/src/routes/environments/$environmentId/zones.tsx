import { DnsWorkbenchPage } from '@/features/zones/pages/dns-workbench-page'
import { dnsSearchDefaults, parseDnsSearch } from '@/features/zones/search'
import { getDocumentTitle } from '@/lib/routing/document-title'
import {
  createFileRoute,
  stripSearchParams,
  type SearchSchemaInput,
} from '@tanstack/react-router'

export const Route = createFileRoute('/environments/$environmentId/zones')({
  head: () => ({ meta: [{ title: getDocumentTitle('DNS') }] }),
  validateSearch: (search: Record<string, unknown> & SearchSchemaInput) =>
    parseDnsSearch(search),
  search: { middlewares: [stripSearchParams(dnsSearchDefaults)] },
  component: ListRoute,
})
function ListRoute() {
  const search = Route.useSearch()
  const navigate = Route.useNavigate()
  const { environmentId } = Route.useParams()
  return (
    <DnsWorkbenchPage
      environmentId={environmentId}
      onSelectionChange={(server, zone) =>
        void navigate({
          search: (current) => ({ ...current, server, zone, page: 1 }),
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
