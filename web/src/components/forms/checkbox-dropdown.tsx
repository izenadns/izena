import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react'

import { Input } from '@/components/ui/input'
import {
  selectOptionClassName,
  selectPopupClassName,
  selectTriggerClassName,
} from '@/components/ui/select-styles'

export type CheckboxDropdownOption = {
  value: string
  label: string
  group?: string
}

/** Multiple selection uses the same surfaces as Select, with native checkboxes. */
export function CheckboxDropdown({
  label,
  options,
  selected,
  onChange,
  disabled = false,
  emptyLabel = 'No options available',
}: {
  label: string
  options: readonly CheckboxDropdownOption[]
  selected: readonly string[]
  onChange: (selected: string[]) => void
  disabled?: boolean
  emptyLabel?: string
}) {
  const id = useId()
  const root = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const popup = useRef<HTMLDivElement>(null)
  const [open, setOpen] = useState(false)
  const [search, setSearch] = useState('')
  const expanded = open && !disabled
  const selectedSet = new Set(selected)
  const searchText = search.toLocaleLowerCase()
  const groups = new Map<string, CheckboxDropdownOption[]>()
  for (const option of options) {
    if (
      !`${option.label} ${option.group ?? ''}`
        .toLocaleLowerCase()
        .includes(searchText)
    )
      continue
    const group = option.group ?? ''
    const matches = groups.get(group)
    if (matches) matches.push(option)
    else groups.set(group, [option])
  }

  useLayoutEffect(() => {
    if (!expanded) return
    const position = () => {
      const anchor = trigger.current?.getBoundingClientRect()
      const panel = popup.current
      if (!anchor || !panel) return
      const width = Math.min(
        Math.max(anchor.width, 128),
        window.innerWidth - 16,
      )
      const below = window.innerHeight - anchor.bottom - 12
      const above = anchor.top - 12
      const upwards = below < Math.min(288, panel.scrollHeight) && above > below
      panel.style.width = `${width}px`
      panel.style.left = `${Math.max(8, Math.min(anchor.left, window.innerWidth - width - 8))}px`
      panel.style.maxHeight = `${Math.max(0, Math.min(288, upwards ? above : below))}px`
      panel.style.top = `${upwards ? Math.max(8, anchor.top - panel.getBoundingClientRect().height - 4) : anchor.bottom + 4}px`
    }
    position()
    const observer =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(position)
        : undefined
    if (trigger.current) observer?.observe(trigger.current)
    if (popup.current) observer?.observe(popup.current)
    window.addEventListener('resize', position)
    window.addEventListener('scroll', position, true)
    return () => {
      observer?.disconnect()
      window.removeEventListener('resize', position)
      window.removeEventListener('scroll', position, true)
    }
  }, [expanded])

  useEffect(() => {
    if (!expanded) return
    popup.current
      ?.querySelector<HTMLInputElement>('input[type="search"]')
      ?.focus()
    const outside = (event: PointerEvent) => {
      if (event.target instanceof Node && !root.current?.contains(event.target))
        setOpen(false)
    }
    // Handle Escape before a surrounding modal interprets it as a close request.
    const keyboard = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return
      event.preventDefault()
      event.stopPropagation()
      setOpen(false)
      trigger.current?.focus()
    }
    window.addEventListener('pointerdown', outside, true)
    window.addEventListener('keydown', keyboard, true)
    return () => {
      window.removeEventListener('pointerdown', outside, true)
      window.removeEventListener('keydown', keyboard, true)
    }
  }, [expanded])

  return (
    <div
      ref={root}
      onBlurCapture={(event) => {
        if (
          event.relatedTarget instanceof Node &&
          !root.current?.contains(event.relatedTarget)
        )
          setOpen(false)
      }}
    >
      <button
        ref={trigger}
        type="button"
        className={selectTriggerClassName}
        aria-expanded={expanded}
        aria-controls={id}
        disabled={disabled}
        onClick={() => {
          setSearch('')
          setOpen(!expanded)
        }}
      >
        <span className="min-w-0 truncate">
          {label}
          {selected.length ? ` · ${selected.length} selected` : ''}
        </span>
        <span className="shrink-0 text-[12px] opacity-60" aria-hidden="true">
          ▾
        </span>
      </button>
      {expanded ? (
        <div
          ref={popup}
          id={id}
          className={`${selectPopupClassName} fixed overflow-auto overscroll-contain p-1`}
          aria-label={label}
        >
          <div className="bg-surface sticky top-0 z-10 pb-1">
            <Input
              type="search"
              aria-label={`Search ${label.toLocaleLowerCase()}`}
              placeholder="Search…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              onKeyDown={(event) => {
                // Filtering a multi-select must never submit its surrounding form.
                if (event.key === 'Enter') event.preventDefault()
              }}
            />
          </div>
          {groups.size ? (
            [...groups.entries()].map(([group, items]) => (
              <fieldset className="min-w-0 border-0 p-0" key={group || 'all'}>
                {group ? (
                  <legend className="text-text-muted px-2 pt-2 pb-1 text-[11px] font-semibold">
                    {group}
                  </legend>
                ) : null}
                {items.map((option) => (
                  <label
                    className={`${selectOptionClassName} hover:bg-surface-muted focus-within:bg-surface-muted gap-2 pr-2`}
                    key={option.value}
                    onPointerDown={(event) => {
                      // Keep modal focus containment from dismissing the popup
                      // before the label activates its checkbox.
                      if (!(event.target instanceof HTMLInputElement))
                        event.preventDefault()
                    }}
                  >
                    <input
                      type="checkbox"
                      aria-label={option.label}
                      checked={selectedSet.has(option.value)}
                      onChange={(event) => {
                        const next = new Set(selectedSet)
                        if (event.target.checked) next.add(option.value)
                        else next.delete(option.value)
                        onChange([...next])
                      }}
                    />
                    <span className="min-w-0">{option.label}</span>
                  </label>
                ))}
              </fieldset>
            ))
          ) : (
            <p className="text-text-muted px-2 py-2 text-[12px]">
              {options.length ? 'No options match the search.' : emptyLabel}
            </p>
          )}
        </div>
      ) : null}
    </div>
  )
}
