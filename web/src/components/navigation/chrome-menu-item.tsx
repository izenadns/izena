import type { ButtonHTMLAttributes, ReactNode } from 'react'
import { Slot } from '@radix-ui/react-slot'

import { cn } from '@/lib/utils'

type ChromeMenuItemVariant = 'default' | 'accent'

export function ChromeMenuItem({
  children,
  asChild = false,
  selected = false,
  variant = 'default',
  type = 'button',
  ...props
}: Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'className' | 'style'> & {
  children: ReactNode
  asChild?: boolean
  selected?: boolean
  variant?: ChromeMenuItemVariant
}) {
  const Component = asChild ? Slot : 'button'

  return (
    <Component
      {...props}
      {...(!asChild ? { type } : {})}
      className={cn(
        'border-chrome-border focus-visible:outline-primary block w-full truncate border-b px-3 py-2.5 text-left text-[10px] tracking-[0.1em] uppercase transition-colors focus-visible:outline-2 focus-visible:outline-offset-[-2px] disabled:cursor-wait disabled:opacity-55',
        variant === 'default' &&
          'text-chrome-text-muted hover:bg-chrome-raised hover:text-chrome-text',
        variant === 'accent' &&
          'border-t-chrome-accent text-chrome-accent hover:bg-chrome-raised hover:text-chrome-text border-t-2 font-semibold',
        selected &&
          variant === 'default' &&
          'bg-chrome-raised text-chrome-text',
      )}
    >
      {children}
    </Component>
  )
}
