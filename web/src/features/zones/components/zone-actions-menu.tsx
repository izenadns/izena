import { useId, useState } from 'react'
import { Button } from '@/components/ui/button'
import { useDismissibleMenu } from '@/hooks/use-dismissible-menu'
import type { DNSAction } from '@/lib/api/openapi.gen'
import { zoneActionItems } from '../zone-actions'

export function ZoneActionsMenu({
  actions,
  refreshing,
  canExport,
  actionPending,
  onRefresh,
  onExport,
  onZoneAction,
}: {
  actions: readonly DNSAction[]
  refreshing: boolean
  canExport: boolean
  actionPending: boolean
  onRefresh: () => void
  onExport: () => void
  onZoneAction: (action: DNSAction) => void
}) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const { containerRef, triggerRef } = useDismissibleMenu(open, setOpen)
  const items = [
    { label: 'Refresh zone', disabled: refreshing, run: onRefresh },
    ...zoneActionItems
      .filter(({ id }) => actions.includes(id))
      .map(({ id, label }) => ({
        label,
        disabled: actionPending,
        run: () => onZoneAction(id),
      })),
    { label: 'Export BIND', disabled: !canExport, run: onExport },
  ]

  return (
    <div
      ref={containerRef}
      className="relative"
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false)
      }}
    >
      <Button
        ref={triggerRef}
        type="button"
        variant="secondary"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => setOpen((value) => !value)}
      >
        More actions{' '}
        <span className="ml-1.5" aria-hidden="true">
          ▾
        </span>
      </Button>
      {open ? (
        <div
          id={id}
          role="group"
          aria-label="Zone actions"
          className="border-border bg-surface absolute inset-x-0 top-full z-30 mt-1 border"
        >
          {items.map(({ label, disabled, run }) => (
            <button
              key={label}
              type="button"
              disabled={disabled}
              className="hover:bg-surface-muted focus-visible:bg-surface-muted focus-visible:outline-primary-deep w-full px-2.5 py-2 text-left text-[12px] focus-visible:outline-2 focus-visible:-outline-offset-2 disabled:opacity-55"
              onClick={() => {
                triggerRef.current?.focus()
                setOpen(false)
                run()
              }}
            >
              {label}
            </button>
          ))}
        </div>
      ) : null}
    </div>
  )
}
