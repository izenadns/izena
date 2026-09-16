import { cn } from '@/lib/utils'
import type { ReactNode } from 'react'

type MetadataItem = {
  label: ReactNode
  value: ReactNode
  technical?: boolean
  truncate?: boolean
}

/** A compact, aligned definition list for operational metadata. */
function DefinitionList({ children }: { children: ReactNode }) {
  return (
    <dl className="text-text-muted grid gap-2 text-[11.5px]">{children}</dl>
  )
}

function DefinitionItem({
  label,
  value,
  technical = false,
  truncate = false,
}: MetadataItem) {
  return (
    <div className="flex items-baseline justify-between gap-4">
      <dt className="text-text-faint shrink-0">{label}</dt>
      <dd
        className={cn(
          'min-w-0 text-right',
          technical && 'mono',
          truncate && 'truncate',
        )}
        title={truncate && typeof value === 'string' ? value : undefined}
      >
        {value}
      </dd>
    </div>
  )
}

/** Repeated operational metadata rows. */
export function MetadataList({ items }: { items: readonly MetadataItem[] }) {
  return (
    <DefinitionList>
      {items.map((item, index) => (
        <DefinitionItem
          key={typeof item.label === 'string' ? item.label : index}
          {...item}
        />
      ))}
    </DefinitionList>
  )
}
