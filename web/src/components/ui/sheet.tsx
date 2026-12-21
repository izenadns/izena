import * as DialogPrimitive from '@radix-ui/react-dialog'
import type { ComponentPropsWithoutRef } from 'react'

import { PanelCloseControl, usePanelFocusReturn } from '@/components/ui/dialog'
import { cn } from '@/lib/utils'

export function Sheet(
  props: Omit<
    ComponentPropsWithoutRef<typeof DialogPrimitive.Root>,
    'className' | 'style'
  >,
) {
  return <DialogPrimitive.Root {...props} />
}

export const SheetTrigger = DialogPrimitive.Trigger

export function SheetContent({
  side = 'right',
  closeDisabled = false,
  children,
  ...props
}: Omit<
  ComponentPropsWithoutRef<typeof DialogPrimitive.Content>,
  'className' | 'style'
> & {
  side?: 'left' | 'right'
  closeDisabled?: boolean
}) {
  const focusReturn = usePanelFocusReturn()
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay className="bg-chrome/[0.58] fixed inset-0 z-50" />
      <DialogPrimitive.Content
        {...focusReturn}
        className={cn(
          'bg-canvas text-foreground border-border-strong fixed inset-y-0 z-50 flex h-dvh w-full flex-col overflow-hidden shadow-none outline-none sm:w-[480px]',
          side === 'right' ? 'right-0 border-l' : 'left-0 border-r',
        )}
        {...props}
        aria-describedby={undefined}
        onEscapeKeyDown={(event) => {
          if (closeDisabled) event.preventDefault()
          props.onEscapeKeyDown?.(event)
        }}
        onPointerDownOutside={(event) => {
          if (closeDisabled) event.preventDefault()
          props.onPointerDownOutside?.(event)
        }}
      >
        {children}
        <PanelCloseControl disabled={closeDisabled} />
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  )
}

export function SheetHeader({
  ...props
}: Omit<ComponentPropsWithoutRef<'div'>, 'className' | 'style'>) {
  return <div className="overlay-panel-header" {...props} />
}

export function SheetTitle({
  ...props
}: Omit<
  ComponentPropsWithoutRef<typeof DialogPrimitive.Title>,
  'className' | 'style'
>) {
  return (
    <DialogPrimitive.Title
      className="overlay-panel-title min-w-0 [overflow-wrap:anywhere]"
      {...props}
    />
  )
}

/** Scrollable sheet body that keeps the footer pinned to the viewport. */
export function SheetBody({
  ...props
}: Omit<ComponentPropsWithoutRef<'div'>, 'className' | 'style'>) {
  return <div className="min-h-0 min-w-0 flex-1 overflow-y-auto" {...props} />
}

export function SheetFooter({
  ...props
}: Omit<ComponentPropsWithoutRef<'div'>, 'className' | 'style'>) {
  return (
    <div
      className="overlay-panel-footer overlay-panel-footer-pinned"
      {...props}
    />
  )
}
