import type { AnyRouteMatch } from '@tanstack/react-router'

declare module '@tanstack/react-router' {
  interface StaticDataRouteOption {
    standalone?: boolean
  }
}

/** Product routes share the authenticated shell; session and unmatched routes stand alone. */
export function usesAppShell(
  matches: readonly Pick<AnyRouteMatch, 'staticData'>[],
): boolean {
  return (
    matches.length > 1 && !matches.some((match) => match.staticData.standalone)
  )
}
