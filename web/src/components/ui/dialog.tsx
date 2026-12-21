import * as DialogPrimitive from '@radix-ui/react-dialog'
import { useRef, type ComponentPropsWithoutRef } from 'react'

import { cn } from '@/lib/utils'

export function Dialog(
  props: Omit<
    ComponentPropsWithoutRef<typeof DialogPrimitive.Root>,
    'className' | 'style'
  >,
) {
  return <DialogPrimitive.Root {...props} />
}

export const DialogTrigger = DialogPrimitive.Trigger

function DialogOverlay({
  ...props
}: Omit<
  ComponentPropsWithoutRef<typeof DialogPrimitive.Overlay>,
  'className' | 'style'
>) {
  return (
    <DialogPrimitive.Overlay
      className="bg-chrome/[0.58] fixed inset-0 z-50"
      {...props}
    />
  )
}

// Controlled panels may be launched by a table action outside Radix's trigger.
export function usePanelFocusReturn() {
  const launcher = useRef<HTMLElement | null>(null)
  return {
    onOpenAutoFocus() {
      const current = document.activeElement
      launcher.current = current instanceof HTMLElement ? current : null
    },
    onCloseAutoFocus(event: Event) {
      if (
        document.activeElement !== document.body ||
        !launcher.current?.isConnected
      )
        return
      event.preventDefault()
      launcher.current.focus({ preventScroll: true })
    },
  }
}

export function DialogContent({
  closeDisabled = false,
  size,
  children,
  ...props
}: Omit<
  ComponentPropsWithoutRef<typeof DialogPrimitive.Content>,
  'className' | 'style'
> & {
  closeDisabled?: boolean
  size: 'compact' | 'medium' | 'editor'
}) {
  const focusReturn = usePanelFocusReturn()
  const sizeClasses = {
    compact: 'sm:max-w-[460px]',
    medium: 'sm:max-w-[640px]',
    editor: 'gap-0 p-0 sm:max-w-[1120px]',
  }[size]

  return (
    <DialogPrimitive.Portal>
      <DialogOverlay
        onClick={(event) => {
          if (closeDisabled) event.preventDefault()
        }}
      />
      <DialogPrimitive.Content
        {...focusReturn}
        {...props}
        className={cn(
          'modal-top-aligned bg-background text-foreground border-border-strong fixed inset-x-0 bottom-0 flex w-full max-w-none translate-x-0 flex-col overflow-hidden border-0 outline-none sm:right-auto sm:left-1/2 sm:w-[calc(100%-3rem)] sm:-translate-x-1/2 sm:border',
          sizeClasses,
        )}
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

export function PanelCloseControl({
  ...props
}: Omit<
  ComponentPropsWithoutRef<typeof DialogPrimitive.Close>,
  'className' | 'style' | 'children'
>) {
  return (
    <DialogPrimitive.Close
      className="overlay-close-control"
      aria-label="Close"
      {...props}
    >
      Close
    </DialogPrimitive.Close>
  )
}

export function DialogBody({
  spacing = 'default',
  ...props
}: Omit<ComponentPropsWithoutRef<'div'>, 'className' | 'style'> & {
  spacing?: 'default' | 'flush'
}) {
  const spacingClasses = spacing === 'flush' ? 'px-0 py-0' : 'px-5 py-5'
  return (
    <div
      className={cn('min-h-0 flex-1 overflow-y-auto', spacingClasses)}
      {...props}
    />
  )
}

export function DialogHeader({
  ...props
}: Omit<ComponentPropsWithoutRef<'div'>, 'className' | 'style'>) {
  return <div className="overlay-panel-header" {...props} />
}

export function DialogTitle({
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

export function DialogDescription({
  ...props
}: Omit<
  ComponentPropsWithoutRef<typeof DialogPrimitive.Description>,
  'className' | 'style'
>) {
  return (
    <DialogPrimitive.Description
      className="text-text-muted block font-sans text-[12.5px] leading-relaxed tracking-normal [overflow-wrap:anywhere] normal-case"
      {...props}
    />
  )
}

export function DialogFooter({
  ...props
}: Omit<ComponentPropsWithoutRef<'div'>, 'className' | 'style'>) {
  return <div className="overlay-panel-footer" {...props} />
}
