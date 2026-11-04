import { HeadContent, createRootRouteWithContext } from '@tanstack/react-router'

import { AppProviders } from '@/app/providers'
import { usesAppShell } from '@/app/route-layout'
import type { AppRouterContext } from '@/app/router-context'
import { ApplicationLayout } from '@/app/shell/app-shell'
import { requireAuthenticatedRoute } from '@/features/auth/guards'
import { getDocumentTitle } from '@/lib/routing/document-title'
import '@/styles/index.css'

export const Route = createRootRouteWithContext<AppRouterContext>()({
  head: () => ({ meta: [{ title: getDocumentTitle('Loading') }] }),
  beforeLoad: (
    options,
  ): ReturnType<typeof requireAuthenticatedRoute> | undefined =>
    usesAppShell(options.matches)
      ? requireAuthenticatedRoute(options)
      : undefined,
  component: RootRoute,
})

function RootRoute() {
  const { queryClient } = Route.useRouteContext()

  return (
    <AppProviders queryClient={queryClient}>
      <HeadContent />
      <ApplicationLayout />
    </AppProviders>
  )
}
