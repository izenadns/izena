import { useRouterState } from '@tanstack/react-router'

import { NavigationLink } from './navigation-link'
import {
  EnvironmentSwitcher,
  type EnvironmentSwitcherProps,
} from '@/features/environments/components/environment-switcher'
import { EnvironmentNavigationList } from '@/features/environments/components/environment-navigation-list'

export function GlobalNavigation({
  layout = 'horizontal',
  onNavigate,
  environmentSelection,
  isSystemAdmin = false,
}: {
  layout?: 'horizontal' | 'vertical'
  onNavigate?: (() => void) | undefined
  environmentSelection: EnvironmentSwitcherProps
  isSystemAdmin?: boolean
}) {
  const pathname = useRouterState({
    select: (state) => state.location.pathname,
  })
  return (
    <nav
      aria-label="Global navigation"
      className={
        layout === 'horizontal'
          ? 'hidden h-full shrink-0 items-stretch lg:flex'
          : 'flex flex-col'
      }
    >
      {layout === 'vertical' ? (
        <h2 className="label border-border border-b px-4 py-3">Global</h2>
      ) : null}
      {isSystemAdmin ? (
        <div
          className={
            layout === 'horizontal'
              ? 'border-chrome-border flex border-l'
              : undefined
          }
        >
          <NavigationLink
            item={{ to: '/identities', label: 'Identities' }}
            active={
              pathname === '/identities' || pathname.startsWith('/identities/')
            }
            layout={layout}
            onNavigate={onNavigate}
          />
        </div>
      ) : null}
      {layout === 'horizontal' ? (
        <div className="flex h-full shrink-0 items-stretch">
          <EnvironmentSwitcher {...environmentSelection} />
        </div>
      ) : (
        <>
          <EnvironmentNavigationList
            {...environmentSelection}
            onNavigate={onNavigate}
          />
          <NavigationLink
            item={{ to: '/environments', label: 'Manage environments' }}
            active={pathname === '/environments'}
            layout="vertical"
            onNavigate={onNavigate}
          />
        </>
      )}
    </nav>
  )
}
