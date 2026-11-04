import { Link } from '@tanstack/react-router'
import type { Session } from '@/features/auth/api'
import type { useLogout } from '@/features/auth/hooks/use-logout'
import type { useEnvironmentContext } from '@/features/environments/hooks/use-environment-context'
import { UserMenu } from './user-menu'
import { PrimaryNavigation } from './primary-navigation'
import { GlobalNavigation } from './global-navigation'
import { BrandMark, BrandWordmark } from '@/components/ui/brand-mark'

export function TopBar({
  session,
  isSystemAdmin,
  logoutMutation,
  environmentContext,
}: {
  session: Session
  isSystemAdmin: boolean
  logoutMutation: ReturnType<typeof useLogout>
  environmentContext: ReturnType<typeof useEnvironmentContext>
}) {
  const environmentSelection = {
    environments: environmentContext.environments,
    selectedEnvironmentId: environmentContext.selectedEnvironmentId,
    selectEnvironment: environmentContext.selectEnvironment,
  }
  return (
    <header className="border-chrome-border bg-chrome text-chrome-text sticky top-0 z-30 flex h-11 shrink-0 flex-nowrap items-stretch border-b">
      <Link to="/" className="flex shrink-0" aria-label="Izena overview">
        <BrandMark />
      </Link>
      <div className="border-chrome-border hidden shrink-0 items-center gap-3 border-r px-4 lg:flex">
        <BrandWordmark />
      </div>
      <PrimaryNavigation
        selectedEnvironment={environmentContext.selectedEnvironment}
        isSystemAdmin={isSystemAdmin}
        environmentSelection={environmentSelection}
      />
      <div className="ml-auto flex min-w-0 items-stretch">
        <GlobalNavigation
          environmentSelection={environmentSelection}
          isSystemAdmin={isSystemAdmin}
        />
        <UserMenu session={session} logoutMutation={logoutMutation} />
      </div>
    </header>
  )
}
