import { createFileRoute } from '@tanstack/react-router'

import { getDocumentTitle } from '@/lib/routing/document-title'
import { Outlet } from '@tanstack/react-router'

export const Route = createFileRoute('/environments')({
  head: () => ({ meta: [{ title: getDocumentTitle('Environments') }] }),
  component: Outlet,
})
