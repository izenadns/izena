import { createFileRoute } from '@tanstack/react-router'

import { OverviewPage } from '@/features/overview/pages/overview-page'

export const Route = createFileRoute('/environments/$environmentId/')({
  component: EnvironmentOverviewRoute,
})

function EnvironmentOverviewRoute() {
  const { environmentId } = Route.useParams()
  return <OverviewPage environmentId={environmentId} />
}
