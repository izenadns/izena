import { NavigationControl } from '@/components/navigation/navigation-control'
import type { EnvironmentSwitcherProps } from './environment-switcher'

/** Inline environment selection within the navigation sheet's scroll flow. */
export function EnvironmentNavigationList({
  environments,
  selectedEnvironmentId,
  selectEnvironment,
  onNavigate,
}: EnvironmentSwitcherProps & { onNavigate?: (() => void) | undefined }) {
  const selectedEnvironment = environments.find(
    ({ id }) => id === selectedEnvironmentId,
  )
  return (
    <details className="group">
      <NavigationControl asChild layout="vertical">
        <summary role="button">
          <span>Environment</span>
          <span className="ml-auto min-w-0 truncate text-[12px] font-normal tracking-normal normal-case">
            {selectedEnvironment?.name ?? 'No environment'}
          </span>
          <span aria-hidden="true" className="text-[9px] group-open:rotate-180">
            ▼
          </span>
        </summary>
      </NavigationControl>
      <div
        className="border-border ml-4 border-l"
        role="group"
        aria-label="Environment choices"
      >
        {environments.map((environment) => (
          <NavigationControl
            key={environment.id}
            layout="vertical"
            active={environment.id === selectedEnvironmentId}
            aria-pressed={environment.id === selectedEnvironmentId}
            onClick={() => {
              void selectEnvironment(environment.id)
              onNavigate?.()
            }}
          >
            <span className="wrap-anywhere whitespace-normal">
              {environment.name}
            </span>
          </NavigationControl>
        ))}
      </div>
    </details>
  )
}
