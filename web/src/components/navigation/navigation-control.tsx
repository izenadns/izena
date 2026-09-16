import { Slot } from '@radix-ui/react-slot'
import type { ButtonHTMLAttributes } from 'react'

/** Shared row and active treatment for navigation links and disclosures. */
export function NavigationControl({
  asChild = false,
  active = false,
  layout,
  ...props
}: Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'className' | 'style'> & {
  asChild?: boolean
  active?: boolean
  layout: 'horizontal' | 'vertical'
}) {
  const Component = asChild ? Slot : 'button'
  return (
    <Component
      {...props}
      {...(!asChild ? { type: props.type ?? 'button' } : {})}
      className={
        layout === 'horizontal'
          ? `text-chrome-text-muted hover:bg-chrome-raised hover:text-chrome-text flex h-full shrink-0 items-center border-b-[3px] px-3 font-sans text-[10px] font-semibold tracking-[0.12em] uppercase transition-colors ${active ? 'border-b-chrome-accent bg-chrome-raised text-chrome-text' : 'border-b-transparent'}`
          : `border-border text-text-muted hover:bg-surface-muted flex min-h-12 w-full items-center gap-4 border-b px-4 text-left text-[11px] font-semibold tracking-[0.12em] uppercase transition-colors ${active ? 'border-l-primary-deep bg-surface-muted text-foreground border-l-[3px]' : 'border-l-[3px] border-l-transparent'}`
      }
    />
  )
}
