import * as SelectPrimitive from '@radix-ui/react-select'
import type { ComponentPropsWithoutRef } from 'react'

import { cn } from '@/lib/utils'
import {
  selectOptionClassName,
  selectPopupClassName,
  selectTriggerClassName,
} from './select-styles'

export function Select(
  props: Omit<
    ComponentPropsWithoutRef<typeof SelectPrimitive.Root>,
    'className' | 'style'
  >,
) {
  return <SelectPrimitive.Root {...props} />
}

export function SelectValue(
  props: Omit<
    ComponentPropsWithoutRef<typeof SelectPrimitive.Value>,
    'className' | 'style'
  >,
) {
  return <SelectPrimitive.Value {...props} />
}

export function SelectTrigger({
  children,
  width = 'full',
  density = 'default',
  ...props
}: Omit<
  ComponentPropsWithoutRef<typeof SelectPrimitive.Trigger>,
  'className' | 'style'
> & {
  width?: 'full' | 'medium' | 'fit'
  density?: 'default' | 'compact'
}) {
  const widthClass = {
    full: 'w-full',
    medium: 'w-[130px]',
    fit: 'w-auto min-w-[4.5rem]',
  }[width]
  return (
    <SelectPrimitive.Trigger
      className={cn(
        selectTriggerClassName,
        '[&>span]:truncate',
        widthClass,
        density === 'compact' && 'text-[length:var(--text-control)]',
      )}
      {...props}
    >
      {children}
      <span className="shrink-0 text-[12px] opacity-60" aria-hidden="true">
        ▾
      </span>
    </SelectPrimitive.Trigger>
  )
}

export function SelectContent({
  children,
  ...props
}: Omit<
  ComponentPropsWithoutRef<typeof SelectPrimitive.Content>,
  'className' | 'style' | 'position'
>) {
  return (
    <SelectPrimitive.Portal>
      <SelectPrimitive.Content
        className={cn(
          selectPopupClassName,
          'relative max-h-[min(18rem,var(--radix-select-content-available-height,18rem))] max-w-[calc(100vw-1rem)] translate-y-1 overflow-hidden',
        )}
        position="popper"
        {...props}
      >
        <SelectPrimitive.Viewport className="p-1">
          {children}
        </SelectPrimitive.Viewport>
      </SelectPrimitive.Content>
    </SelectPrimitive.Portal>
  )
}

export function SelectItem({
  children,
  ...props
}: Omit<
  ComponentPropsWithoutRef<typeof SelectPrimitive.Item>,
  'className' | 'style'
>) {
  return (
    <SelectPrimitive.Item
      className={cn(
        selectOptionClassName,
        'focus:bg-surface-muted focus:text-foreground pr-8 data-[disabled]:pointer-events-none data-[disabled]:opacity-50',
      )}
      {...props}
    >
      <SelectPrimitive.ItemText>{children}</SelectPrimitive.ItemText>
      <span className="absolute right-2 flex size-3.5 items-center justify-center">
        <SelectPrimitive.ItemIndicator>✓</SelectPrimitive.ItemIndicator>
      </span>
    </SelectPrimitive.Item>
  )
}
