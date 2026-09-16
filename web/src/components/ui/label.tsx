import * as LabelPrimitive from '@radix-ui/react-label'
import type { ComponentPropsWithoutRef } from 'react'

export function Label({
  ...props
}: Omit<
  ComponentPropsWithoutRef<typeof LabelPrimitive.Root>,
  'className' | 'style'
>) {
  return <LabelPrimitive.Root className="label" {...props} />
}
