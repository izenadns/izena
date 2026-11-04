import { PersonalTokensPage } from '@/features/identities/pages/personal-tokens-page'
import {
  parseTokenSearch,
  tokenSearchDefaults,
} from '@/features/identities/token-search'
import { getDocumentTitle } from '@/lib/routing/document-title'
import {
  createFileRoute,
  stripSearchParams,
  type SearchSchemaInput,
} from '@tanstack/react-router'

export const Route = createFileRoute('/tokens')({
  head: () => ({ meta: [{ title: getDocumentTitle('Personal tokens') }] }),
  validateSearch: (search: Record<string, unknown> & SearchSchemaInput) =>
    parseTokenSearch(search),
  search: { middlewares: [stripSearchParams(tokenSearchDefaults)] },
  component: ListRoute,
})
function ListRoute() {
  const search = Route.useSearch()
  const navigate = Route.useNavigate()
  return (
    <PersonalTokensPage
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
