import type { ComponentProps } from 'react'
import { forwardRef } from 'react'

const Input = forwardRef<
  HTMLInputElement,
  Omit<ComponentProps<'input'>, 'className' | 'style'> & {
    variant?: 'default' | 'compact' | 'technical'
  }
>(({ type, variant = 'default', ...props }, ref) => (
  <input
    className={`field-control flex h-[30px] px-[0.6rem] leading-none ${variant === 'technical' ? 'mono text-[12px]' : `font-sans ${variant === 'compact' ? 'text-[11px]' : 'text-[13px]'}`}`}
    ref={ref}
    type={type}
    {...props}
  />
))
Input.displayName = 'Input'

export { Input }
