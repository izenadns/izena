import { useRef } from 'react'
import type { KeyboardEvent } from 'react'

import { cn } from '@/lib/utils'

interface SegmentedTabOption<T extends string> {
  id: T
  label: string
  count?: number
}

/** Arrow keys cycle through the tabs while keeping focus on the active tab. */
export function SegmentedTabs<T extends string>({
  id,
  options,
  value,
  onChange,
  ariaLabel,
}: {
  id: string
  options: readonly SegmentedTabOption<T>[]
  value: T
  onChange: (value: T) => void
  ariaLabel: string
}) {
  const refs = useRef<Array<HTMLButtonElement | null>>([])

  const focusTab = (index: number) => {
    const normalized = (index + options.length) % options.length
    refs.current[normalized]?.focus()
    onChange(options[normalized]!.id)
  }

  const handleKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    index: number,
  ) => {
    if (event.key === 'ArrowRight') {
      event.preventDefault()
      focusTab(index + 1)
    } else if (event.key === 'ArrowLeft') {
      event.preventDefault()
      focusTab(index - 1)
    } else if (event.key === 'Home') {
      event.preventDefault()
      focusTab(0)
    } else if (event.key === 'End') {
      event.preventDefault()
      focusTab(options.length - 1)
    }
  }

  return (
    <div
      id={id}
      className="border-border bg-surface-muted rounded-control flex max-w-full min-w-0 items-stretch border"
      role="tablist"
      aria-label={ariaLabel}
    >
      {options.map((option, index) => {
        const selected = option.id === value
        return (
          <button
            key={option.id}
            ref={(element) => {
              refs.current[index] = element
            }}
            type="button"
            role="tab"
            id={`${id}-${option.id}-tab`}
            aria-selected={selected}
            aria-controls={`${id}-panel`}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(option.id)}
            onKeyDown={(event) => handleKeyDown(event, index)}
            className={cn(
              'border-border relative flex min-w-0 flex-col items-center justify-center gap-1 border-r px-2 py-2 tab-label text-control font-medium leading-tight [overflow-wrap:anywhere] last:border-r-0 sm:flex-row sm:gap-2 sm:px-4',
              selected
                ? 'bg-surface text-foreground'
                : 'text-muted-foreground hover:bg-surface-muted hover:text-foreground',
            )}
          >
            {selected ? (
              <span
                className="bg-primary absolute inset-x-0 top-0 h-[2px]"
                aria-hidden="true"
              />
            ) : null}
            {option.label}
            {option.count !== undefined ? (
              <span
                className={
                  selected
                    ? 'text-emphasis tabular-nums'
                    : 'text-muted-foreground tabular-nums'
                }
              >
                {option.count}
              </span>
            ) : null}
          </button>
        )
      })}
    </div>
  )
}
