import { createFileRoute } from '@tanstack/react-router'

import { environmentCatalogQueryOptions } from '@/features/environments/queries'
import { getDocumentTitle } from '@/lib/routing/document-title'
import { parseUuidParam } from '@/lib/routing/route-params'
import { Outlet } from '@tanstack/react-router'

export const Route = createFileRoute('/environments/$environmentId')({
  head: () => ({ meta: [{ title: getDocumentTitle('Environment') }] }),
  params: {
    parse: (params) => parseUuidParam('environmentId', params),
  },
  beforeLoad: async ({ context, params }) => {
    const options = {
      ...environmentCatalogQueryOptions(),
      staleTime: 0,
    }
    const known = context.queryClient
      .getQueryData(options.queryKey)
      ?.items.some((environment) => environment.id === params.environmentId)
    if (known) {
      void context.queryClient.prefetchQuery(options)
    } else {
      await context.queryClient.fetchQuery(options)
    }
  },
  component: Outlet,
})
