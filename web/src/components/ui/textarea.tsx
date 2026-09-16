import type { ComponentProps } from 'react'

export function Textarea({
  variant = 'default',
  ...props
}: Omit<ComponentProps<'textarea'>, 'className' | 'style'> & {
  variant?: 'default' | 'technical' | 'large'
}) {
  return (
    <textarea
      className={`field-control resize-y px-[0.6rem] py-2 leading-5 ${variant === 'technical' ? 'mono text-[12px]' : `font-sans text-[13px] ${variant === 'large' ? 'min-h-20' : 'min-h-14'}`}`}
      {...props}
    />
  )
}
