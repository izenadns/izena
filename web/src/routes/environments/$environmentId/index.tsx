import { createFileRoute } from '@tanstack/react-router'

import { OverviewPage } from '@/features/overview/pages/overview-page'
import { getDocumentTitle } from '@/lib/routing/document-title'

export const Route = createFileRoute('/environments/$environmentId/')({
  head: () => ({ meta: [{ title: getDocumentTitle('Overview') }] }),
  component: EnvironmentOverviewRoute,
})

function EnvironmentOverviewRoute() {
  const { environmentId } = Route.useParams()
  return <OverviewPage environmentId={environmentId} />
}
