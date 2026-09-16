import type { ReactNode } from 'react'

import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'

export function FormSheetForm({
  onSubmit,
  children,
  autoComplete,
}: {
  onSubmit: () => void | Promise<void>
  children: ReactNode
  autoComplete?: 'on' | 'off'
}) {
  return (
    <form
      autoComplete={autoComplete}
      className="flex min-h-0 flex-1 flex-col overflow-hidden"
      onSubmit={(event) => {
        event.preventDefault()
        void onSubmit()
      }}
    >
      {children}
    </form>
  )
}

export function FormSheetBody({ children }: { children: ReactNode }) {
  return (
    <SheetBody>
      <div className="grid gap-4 px-5 py-4">{children}</div>
    </SheetBody>
  )
}

/**
 * Shared shell for editable sheets. Forms remain responsible for their own
 * TanStack Form context, validation, mutation, and footer actions.
 */
export function FormSheet({
  open = true,
  onOpenChange,
  title,
  error,
  closeDisabled = false,
  children,
}: {
  open?: boolean
  onOpenChange: (open: boolean) => void
  title: ReactNode
  error?: ReactNode
  closeDisabled?: boolean
  children: ReactNode
}) {
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent closeDisabled={closeDisabled}>
        <SheetHeader>
          <SheetTitle>{title}</SheetTitle>
        </SheetHeader>
        {error ? <div className="grid gap-3 px-5 pt-4">{error}</div> : null}
        {children}
      </SheetContent>
    </Sheet>
  )
}
