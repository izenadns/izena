import { cva, type VariantProps } from 'class-variance-authority'
import type { HTMLAttributes } from 'react'
import { forwardRef } from 'react'

import { cn } from '@/lib/utils'

const alertVariants = cva(
  'w-full min-w-0 [overflow-wrap:anywhere] border-y border-y-border border-l-[3px] bg-surface-muted px-5 py-3.5 text-[13px] leading-[1.5]',
  {
    variants: {
      variant: {
        ok: 'border-l-primary text-foreground',
        warn: 'border-l-warning text-foreground',
        error: 'border-l-error text-foreground',
      },
    },
    defaultVariants: {
      variant: 'ok',
    },
  },
)

const Alert = forwardRef<
  HTMLDivElement,
  Omit<HTMLAttributes<HTMLDivElement>, 'className' | 'style'> &
    Omit<VariantProps<typeof alertVariants>, 'className'>
>(({ variant, ...props }, ref) => (
  <div
    className={cn(alertVariants({ variant }))}
    ref={ref}
    role="alert"
    {...props}
  />
))
Alert.displayName = 'Alert'

const AlertTitle = forwardRef<
  HTMLHeadingElement,
  Omit<HTMLAttributes<HTMLHeadingElement>, 'className' | 'style'>
>(({ ...props }, ref) => (
  <h2
    className="font-sans text-[11px] leading-none font-semibold tracking-[0.12em] text-current uppercase"
    ref={ref}
    {...props}
  />
))
AlertTitle.displayName = 'AlertTitle'

const AlertDescription = forwardRef<
  HTMLDivElement,
  Omit<HTMLAttributes<HTMLDivElement>, 'className' | 'style'>
>(({ ...props }, ref) => (
  <div
    className="text-text-muted mt-1.5 [&_p]:leading-[1.5] [&_ul]:mt-1.5 [&_ul]:space-y-1"
    ref={ref}
    {...props}
  />
))
AlertDescription.displayName = 'AlertDescription'

export { Alert, AlertDescription, AlertTitle }
