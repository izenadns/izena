import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import type { ButtonHTMLAttributes } from 'react'
import { forwardRef } from 'react'

import { cn } from '@/lib/utils'

const buttonVariants = cva(
  'inline-flex h-[30px] shrink-0 items-center justify-center whitespace-nowrap border px-[0.7rem] font-sans text-[11px] font-semibold uppercase tracking-[0.08em] transition-[background-color,border-color,color] duration-120 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-deep disabled:pointer-events-none disabled:cursor-wait disabled:opacity-55',
  {
    variants: {
      variant: {
        default:
          'border-primary bg-primary text-primary-foreground hover:border-primary-deep hover:bg-primary-deep',
        secondary:
          'border-border bg-surface text-text-muted hover:border-border-strong hover:bg-surface-muted hover:text-foreground',
        destructive:
          'border-error bg-error text-primary-foreground hover:border-error hover:bg-error/90',
        outline:
          'border-border bg-transparent text-text-muted hover:border-border-strong hover:bg-surface-muted hover:text-foreground',
        'outline-primary':
          'border-border bg-transparent text-primary-deep hover:border-border-strong hover:bg-surface-muted',
        'outline-destructive':
          'border-error bg-surface text-error hover:bg-error/10',
      },
      size: {
        default: '',
        compact: 'h-[22px] px-2 text-[10px]',
      },
    },
    defaultVariants: {
      variant: 'default',
      size: 'default',
    },
  },
)

export interface ButtonProps
  extends
    Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'className' | 'style'>,
    Omit<VariantProps<typeof buttonVariants>, 'className'> {
  asChild?: boolean
  width?: 'auto' | 'full'
}

const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  ({ asChild = false, size, variant, width = 'auto', ...props }, ref) => {
    const Component = asChild ? Slot : 'button'

    return (
      <Component
        className={cn(
          buttonVariants({ size, variant }),
          width === 'full' && 'w-full',
        )}
        ref={ref}
        {...props}
      />
    )
  },
)
Button.displayName = 'Button'

export { Button }
