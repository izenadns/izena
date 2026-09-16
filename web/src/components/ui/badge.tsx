import type { HTMLAttributes } from 'react'

/** Category and role labels; operational states use StatusMark. */
export function Badge(
  props: Omit<HTMLAttributes<HTMLDivElement>, 'className' | 'style'>,
) {
  return (
    <div
      className="label-chip border-primary/30 bg-primary/10 text-primary-deep"
      {...props}
    />
  )
}
