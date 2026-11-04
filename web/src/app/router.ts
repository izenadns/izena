import { createRouter } from '@tanstack/react-router'

import {
  ApplicationError,
  ApplicationNotFound,
  ApplicationPending,
} from '@/app/route-boundaries'
import { createAppQueryClient } from '@/lib/query/query-client'
import { routeTree } from '@/routeTree.gen'

export function getRouter() {
  const queryClient = createAppQueryClient()

  return createRouter({
    routeTree,
    context: { queryClient },
    defaultPreload: 'intent',
    scrollRestoration: true,
    defaultErrorComponent: ApplicationError,
    defaultNotFoundComponent: ApplicationNotFound,
    defaultPendingComponent: ApplicationPending,
  })
}

declare module '@tanstack/react-router' {
  interface Register {
    router: ReturnType<typeof getRouter>
  }
}
