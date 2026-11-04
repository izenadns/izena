import { EnvironmentLandingPage } from '@/features/environments/pages/environment-landing-page'
import {
  environmentSearchDefaults,
  parseEnvironmentSearch,
} from '@/features/environments/search'
import {
  createFileRoute,
  stripSearchParams,
  type SearchSchemaInput,
} from '@tanstack/react-router'

export const Route = createFileRoute('/environments/')({
  validateSearch: (search: Record<string, unknown> & SearchSchemaInput) =>
    parseEnvironmentSearch(search),
  search: { middlewares: [stripSearchParams(environmentSearchDefaults)] },
  component: ListRoute,
})
function ListRoute() {
  const search = Route.useSearch()
  const navigate = Route.useNavigate()
  return (
    <EnvironmentLandingPage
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
