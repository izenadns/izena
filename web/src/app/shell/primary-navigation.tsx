import { useRouterState } from '@tanstack/react-router'
import { useState } from 'react'

import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import type { EnvironmentSummary } from '@/features/environments/context'
import type { EnvironmentSwitcherProps } from '@/features/environments/components/environment-switcher'

import { NavigationLink, type NavigationItem } from './navigation-link'
import { GlobalNavigation } from './global-navigation'

function NavigationLinks({
  items,
  pathname,
  environmentRoot,
  onNavigate,
  layout,
}: {
  items: NavigationItem[]
  pathname: string
  environmentRoot: string | undefined
  onNavigate?: () => void
  layout: 'horizontal' | 'vertical'
}) {
  const isActive = (item: NavigationItem) => {
    if (item.to === '/' || item.to === '/environments/$environmentId') {
      return (
        pathname === '/' ||
        pathname === environmentRoot ||
        pathname === `${environmentRoot}/`
      )
    }
    const href = item.params
      ? item.to.replace('$environmentId', item.params.environmentId)
      : item.to
    return pathname === href || pathname.startsWith(`${href}/`)
  }

  return (
    <nav
      aria-label="Primary navigation"
      className={
        layout === 'horizontal'
          ? 'hidden h-full min-w-0 items-stretch lg:flex'
          : 'flex flex-col'
      }
    >
      {items.map((item) => (
        <div
          key={item.to}
          className={
            layout === 'horizontal'
              ? 'border-chrome-border flex shrink-0 border-r'
              : undefined
          }
        >
          <NavigationLink
            item={item}
            active={isActive(item)}
            layout={layout}
            onNavigate={onNavigate}
          />
        </div>
      ))}
    </nav>
  )
}

export function PrimaryNavigation({
  selectedEnvironment,
  isSystemAdmin = false,
  environmentSelection,
}: {
  selectedEnvironment: EnvironmentSummary | undefined
  isSystemAdmin?: boolean
  environmentSelection: EnvironmentSwitcherProps
}) {
  const [open, setOpen] = useState(false)
  const pathname = useRouterState({
    select: (state) => state.location.pathname,
  })
  const environmentId = selectedEnvironment?.id
  const environmentRoot = environmentId
    ? `/environments/${environmentId}`
    : undefined
  const inEnvironmentRoute = Boolean(
    environmentRoot &&
    (pathname === environmentRoot ||
      pathname.startsWith(`${environmentRoot}/`)),
  )
  const wholeEnvironment = Boolean(selectedEnvironment?.role)
  const items: NavigationItem[] = [
    environmentId && inEnvironmentRoute
      ? {
          to: '/environments/$environmentId',
          params: { environmentId },
          label: 'Overview',
        }
      : { to: '/', label: 'Overview' },
  ]

  if (environmentId) {
    items.push({
      to: '/environments/$environmentId/servers',
      params: { environmentId },
      label: 'Servers',
    })
    items.push({
      to: '/environments/$environmentId/zones',
      params: { environmentId },
      label: 'DNS',
    })
    if (wholeEnvironment) {
      items.push({
        to: '/environments/$environmentId/access',
        params: { environmentId },
        label: 'Access',
      })
    }
    items.push({
      to: '/environments/$environmentId/audit',
      params: { environmentId },
      label: 'Audit',
    })
  }

  return (
    <>
      <NavigationLinks
        items={items}
        pathname={pathname}
        environmentRoot={environmentRoot}
        layout="horizontal"
      />
      <button
        type="button"
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-label="Open primary navigation"
        className="border-chrome-border text-chrome-text-muted hover:bg-chrome-raised hover:text-chrome-text flex items-center border-r px-4 text-[10px] font-semibold tracking-[0.14em] uppercase transition-colors lg:hidden"
        onClick={() => setOpen(true)}
      >
        Menu
      </button>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="left" aria-describedby={undefined}>
          <SheetHeader>
            <SheetTitle>Navigation</SheetTitle>
          </SheetHeader>
          <SheetBody>
            <NavigationLinks
              items={items}
              pathname={pathname}
              environmentRoot={environmentRoot}
              layout="vertical"
              onNavigate={() => setOpen(false)}
            />
            <GlobalNavigation
              layout="vertical"
              isSystemAdmin={isSystemAdmin}
              environmentSelection={environmentSelection}
              onNavigate={() => setOpen(false)}
            />
          </SheetBody>
        </SheetContent>
      </Sheet>
    </>
  )
}
