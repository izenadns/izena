import type { ReactNode } from 'react'

/** Compact key-value pair for inline operational details. */
export function InlineKeyValue({
  label,
  value,
}: {
  label: ReactNode
  value: ReactNode
}) {
  return (
    <span className="inline-key-value">
      <span className="inline-key-value-label">{label}</span>
      <span className="inline-key-value-value">{value}</span>
    </span>
  )
}
