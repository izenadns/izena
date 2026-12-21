import { startTransition, useOptimistic, type ReactNode } from 'react'

import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'

type SearchFilterBase = {
  id: string
  label?: string
  value: string
  placeholder?: string
  disabled?: boolean
  span?: 'default' | 'two'
}

export type SearchFilter =
  | (SearchFilterBase & {
      type: 'text'
      invalid?: boolean
      onValueChange: (value: string) => Promise<void>
    })
  | (SearchFilterBase & {
      type: 'select'
      onValueChange: (value: string) => void
      options: readonly { value: string; label: string }[]
      onOpenChange?: (open: boolean) => void
    })

type SearchFilterBarProps = {
  filters: readonly SearchFilter[]
  layout?: 'cards' | 'sidebar'
  summary?: ReactNode
  onClearFilters?: () => void
}

function FilterControl({ filter }: { filter: SearchFilter }) {
  const [text, setText] = useOptimistic(filter.value)
  if (filter.type === 'select') {
    return (
      <Select
        value={filter.value}
        disabled={filter.disabled ?? false}
        onValueChange={filter.onValueChange}
        onOpenChange={filter.onOpenChange}
      >
        <SelectTrigger
          id={filter.id}
          aria-label={filter.label ?? filter.placeholder ?? filter.id}
          density="compact"
        >
          <SelectValue placeholder={filter.placeholder} />
        </SelectTrigger>
        <SelectContent>
          {filter.options.map((option) => (
            <SelectItem key={option.value} value={option.value}>
              {option.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    )
  }

  return (
    <Input
      id={filter.id}
      aria-label={filter.label ?? filter.placeholder ?? filter.id}
      type="search"
      aria-invalid={filter.invalid || undefined}
      variant="compact"
      value={text}
      disabled={filter.disabled ?? false}
      onChange={(event) => {
        const value = event.target.value
        startTransition(async () => {
          setText(value)
          await filter.onValueChange(value)
        })
      }}
      placeholder={filter.placeholder}
    />
  )
}

export function SearchFilterBar({
  filters,
  layout = 'cards',
  summary,
  onClearFilters,
}: SearchFilterBarProps) {
  if (layout === 'sidebar') {
    const searchFilters = filters.filter((filter) => filter.type === 'text')
    const selectFilters = filters.filter((filter) => filter.type === 'select')
    return (
      <div className="flex flex-col gap-2">
        {searchFilters.map((filter) => (
          <FilterControl key={filter.id} filter={filter} />
        ))}
        {selectFilters.length > 0 ? (
          <div className="grid grid-cols-2 gap-2">
            {selectFilters.map((filter) => (
              <FilterControl key={filter.id} filter={filter} />
            ))}
          </div>
        ) : null}
        {summary || onClearFilters ? (
          <div className="flex items-center justify-between gap-2">
            {summary ? <span className="label">{summary}</span> : <span />}
            {onClearFilters ? (
              <button
                type="button"
                className="label hover:text-foreground disabled:text-text-faint"
                onClick={onClearFilters}
              >
                Clear
              </button>
            ) : null}
          </div>
        ) : null}
      </div>
    )
  }

  const cardSize =
    'grow basis-full sm:basis-[calc(50%-1px)] lg:basis-[calc(33.333%-1px)] xl:basis-[calc(25%-1px)] 2xl:basis-[calc(20%-1px)]'
  const wideCardSize =
    'grow-[2] basis-full lg:basis-[calc(66.666%-1px)] xl:basis-[calc(50%-1px)] 2xl:basis-[calc(40%-1px)]'

  return (
    <div className="border-border bg-border flex flex-wrap gap-px border-b">
      {filters.map((filter) => (
        <div
          key={filter.id}
          className={`bg-surface px-page-gutter min-w-0 py-2 ${filter.span === 'two' ? wideCardSize : cardSize}`}
        >
          <label className="field-stack" htmlFor={filter.id}>
            {filter.label ? (
              <span className="label">{filter.label}</span>
            ) : null}
            <FilterControl filter={filter} />
          </label>
        </div>
      ))}
    </div>
  )
}
