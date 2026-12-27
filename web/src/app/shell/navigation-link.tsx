import type { EnvironmentDestination } from '@/lib/product-config'
import { Link } from '@tanstack/react-router'
import { NavigationControl } from '@/components/navigation/navigation-control'

export type NavigationItem = {
  to:
    | '/'
    | '/identities'
    | '/environments'
    | '/environments/$environmentId'
    | EnvironmentDestination
  label: string
  params?: { environmentId: string }
}

/** One link presentation for environment and global header navigation. */
export function NavigationLink({
  item,
  active,
  layout,
  onNavigate,
}: {
  item: NavigationItem
  active: boolean
  layout: 'horizontal' | 'vertical'
  onNavigate?: (() => void) | undefined
}) {
  const { label, ...destination } = item
  return (
    <NavigationControl asChild active={active} layout={layout}>
      <Link
        {...destination}
        activeOptions={{ exact: true, includeSearch: false }}
        aria-current={active ? 'page' : undefined}
        onClick={onNavigate}
      >
        {label}
      </Link>
    </NavigationControl>
  )
}
