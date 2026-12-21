import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import type { ButtonHTMLAttributes } from 'react'
import { forwardRef } from 'react'

import { cn } from '@/lib/utils'

const buttonVariants = cva(
  'action-button rounded-control inline-flex shrink-0 items-center justify-center whitespace-nowrap border font-sans font-semibold motion-safe:transition-colors motion-safe:duration-[120ms] focus-visible:outline-2 disabled:pointer-events-none disabled:aria-busy:pointer-events-auto disabled:aria-busy:cursor-wait',
  {
    variants: {
      variant: {
        default:
          'action-primary bg-primary text-primary-foreground hover:bg-primary-deep',
        secondary:
          'border-input bg-surface text-text-muted hover:border-border-strong hover:bg-surface-muted hover:text-foreground',
        destructive: 'action-destructive border-error',
        outline:
          'border-input bg-transparent text-text-muted hover:border-border-strong hover:bg-surface-muted hover:text-foreground',
        'outline-primary':
          'border-input bg-transparent text-emphasis hover:border-border-strong hover:bg-surface-muted',
        'outline-destructive':
          'action-destructive-outline border-error bg-surface hover:bg-error/10',
      },
      size: {
        default: 'action-regular',
        compact: 'action-compact px-2',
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
