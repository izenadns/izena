import { useState } from 'react'
import { Link } from '@tanstack/react-router'

import { useDismissibleMenu } from '@/hooks/use-dismissible-menu'
import { ChromeMenuPanel } from '@/components/navigation/chrome-menu-panel'
import { ChromeMenuItem } from '@/components/navigation/chrome-menu-item'
import type { EnvironmentSummary } from '../context'

export type EnvironmentSwitcherProps = {
  environments: readonly EnvironmentSummary[]
  selectedEnvironmentId: string | null
  selectEnvironment: (environmentId: string) => Promise<void>
}

export function EnvironmentSwitcher({
  environments,
  selectedEnvironmentId,
  selectEnvironment,
}: EnvironmentSwitcherProps) {
  const selectedEnvironment = environments.find(
    ({ id }) => id === selectedEnvironmentId,
  )
  const [open, setOpen] = useState(false)
  const { containerRef, triggerRef } = useDismissibleMenu(open, setOpen)

  return (
    <div
      ref={containerRef}
      className="border-chrome-border relative flex w-full items-stretch border-l"
    >
      <button
        ref={triggerRef}
        type="button"
        aria-expanded={open}
        title={selectedEnvironment?.name}
        className="hover:bg-chrome-raised flex h-full w-full items-center justify-between gap-2.5 px-4 text-left transition-colors"
        onClick={() => setOpen((value) => !value)}
      >
        <span className="min-w-0">
          <span className="text-chrome-text-muted block text-[9px] font-medium tracking-[0.16em] uppercase">
            Environment
          </span>
          <span className="text-chrome-text mt-1 block max-w-32 truncate text-[12.5px] leading-none font-medium">
            {selectedEnvironment?.name ?? 'No environment'}
          </span>
        </span>
        <span
          className="text-chrome-text-muted ml-1 text-[9px]"
          aria-hidden="true"
        >
          {open ? '▲' : '▼'}
        </span>
      </button>

      {open ? (
        <ChromeMenuPanel label="Environment menu">
          {environments.map((environment) => {
            const selected = environment.id === selectedEnvironmentId
            return (
              <ChromeMenuItem
                key={environment.id}
                selected={selected}
                onClick={() => {
                  setOpen(false)
                  void selectEnvironment(environment.id)
                }}
              >
                <span className="wrap-anywhere whitespace-normal">
                  {environment.name}
                </span>
              </ChromeMenuItem>
            )
          })}
          <ChromeMenuItem asChild variant="accent">
            <Link
              to="/environments"
              onClick={() => {
                setOpen(false)
              }}
            >
              Manage environments
            </Link>
          </ChromeMenuItem>
        </ChromeMenuPanel>
      ) : null}
    </div>
  )
}
