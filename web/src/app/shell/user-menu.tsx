import { useNavigate } from '@tanstack/react-router'
import { useState } from 'react'

import type { Session } from '@/features/auth/api'
import { useLogoutAction } from '@/contexts/logout'
import { useDismissibleMenu } from '@/hooks/use-dismissible-menu'
import { ChromeMenuPanel } from '@/components/navigation/chrome-menu-panel'
import { ChromeMenuItem } from '@/components/navigation/chrome-menu-item'

export function UserMenu({ session }: { session: Session }) {
  const logoutMutation = useLogoutAction()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const { containerRef, triggerRef } = useDismissibleMenu(open, setOpen)

  return (
    <div
      ref={containerRef}
      className="border-chrome-border relative flex min-w-0 items-stretch border-l"
    >
      <button
        ref={triggerRef}
        type="button"
        aria-expanded={open}
        aria-label="Open session menu"
        className="hover:bg-chrome-raised flex min-w-0 items-center gap-2 px-3 transition-colors"
        onClick={() => setOpen((value) => !value)}
      >
        <span className="mono text-chrome-text-muted block min-w-0 truncate text-[11px]">
          {session.email}
        </span>
        <span className="text-chrome-text-muted text-[9px]" aria-hidden="true">
          {open ? '▲' : '▼'}
        </span>
      </button>

      {open ? (
        <ChromeMenuPanel label="Session menu">
          <p className="mono border-chrome-border text-chrome-text-muted border-b px-3 py-2.5 text-[11px] wrap-anywhere">
            {session.email}
          </p>
          {session.identity_provider === 'local' ? (
            <ChromeMenuItem
              onClick={() => {
                setOpen(false)
                void navigate({
                  to: '/session/password-change',
                  search: { redirect: '/' },
                })
              }}
            >
              Change password
            </ChromeMenuItem>
          ) : null}
          <ChromeMenuItem
            onClick={() => {
              setOpen(false)
              void navigate({ to: '/tokens' })
            }}
          >
            Personal tokens
          </ChromeMenuItem>
          <ChromeMenuItem
            variant="accent"
            onClick={() => {
              setOpen(false)
              logoutMutation.mutate()
            }}
            disabled={logoutMutation.isPending}
          >
            {logoutMutation.isPending ? 'Signing out…' : 'Sign out'}
          </ChromeMenuItem>
        </ChromeMenuPanel>
      ) : null}
    </div>
  )
}
