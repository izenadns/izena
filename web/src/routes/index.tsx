import { createFileRoute } from '@tanstack/react-router'

import { OverviewPage } from '@/features/overview/pages/overview-page'
import { getDocumentTitle } from '@/lib/routing/document-title'

export const Route = createFileRoute('/')({
  head: () => ({ meta: [{ title: getDocumentTitle('Overview') }] }),
  component: OverviewPage,
})
