import type { ComponentProps } from 'react'
import { cn } from '@/lib/utils'

export function Table({
  scrollParent = false,
  layout = 'auto',
  minWidth = 0,
  ...props
}: Omit<ComponentProps<'table'>, 'className' | 'style'> & {
  /** The surrounding page scrollport handles horizontal and vertical scrolling. */
  scrollParent?: boolean | 'desktop'
  layout?: 'auto' | 'fixed'
  minWidth?: number
}) {
  const scrollClass =
    scrollParent === true
      ? undefined
      : scrollParent === 'desktop'
        ? 'overflow-x-auto lg:overflow-visible'
        : 'overflow-x-auto'
  return (
    <div className={cn('relative w-full', scrollClass)}>
      <table
        className={cn(
          'w-full caption-bottom text-[13px]',
          layout === 'fixed' && 'table-fixed',
        )}
        style={{ minWidth }}
        {...props}
      />
    </div>
  )
}

export function TableHeader({
  sticky = false,
  ...props
}: Omit<ComponentProps<'thead'>, 'className' | 'style'> & {
  sticky?: boolean | 'desktop'
}) {
  const stickyClasses =
    sticky === true
      ? '[&_th]:data-page-table-head'
      : sticky === 'desktop'
        ? '[&_th]:data-page-workbench-table-head'
        : ''
  return (
    <thead
      className={cn(
        'bg-surface-muted [&_tr]:border-b',
        stickyClasses,
        sticky === true && '[&_th]:bg-surface-muted',
        sticky === 'desktop' && 'lg:[&_th]:bg-surface-muted',
      )}
      {...props}
    />
  )
}

export function TableBody({
  ...props
}: Omit<ComponentProps<'tbody'>, 'className' | 'style'>) {
  return <tbody className="[&_tr:last-child]:border-0" {...props} />
}

/** Actions keep an accessible heading without a redundant visible label. */
export function TableActionHead() {
  return (
    <TableHead align="right" column="actions">
      <span className="sr-only">Actions</span>
    </TableHead>
  )
}

/** Table controls stay on one line and establish their intrinsic column width. */
export function TableActions({
  children,
}: {
  children: ComponentProps<'div'>['children']
}) {
  return (
    <div className="inline-flex min-w-max flex-nowrap items-center gap-2 whitespace-nowrap">
      {children}
    </div>
  )
}

export function TableRow({
  ...props
}: Omit<ComponentProps<'tr'>, 'className' | 'style'>) {
  return (
    <tr
      className="border-border hover:bg-surface-muted/60 data-[state=selected]:bg-surface-muted border-b transition-colors"
      {...props}
    />
  )
}

export function TableHead({
  align = 'left',
  column = 'default',
  ...props
}: Omit<ComponentProps<'th'>, 'className' | 'style'> & {
  align?: 'left' | 'right'
  column?: 'default' | 'name' | 'short' | 'numeric' | 'value' | 'actions'
}) {
  return (
    <th
      className={cn(
        'text-text-muted first:pl-page-gutter last:pr-page-gutter h-9 px-3 text-left align-middle font-sans text-[10px] font-semibold tracking-[0.12em] uppercase [&:has([role=checkbox])]:pr-0',
        align === 'right' && 'text-right',
        column === 'name' && 'w-[26%] min-w-[128px]',
        column === 'short' && 'w-[92px]',
        column === 'numeric' && 'w-[70px]',
        column === 'value' && 'min-w-[160px]',
        column === 'actions' && 'w-px whitespace-nowrap',
      )}
      {...props}
    />
  )
}

export function TableCell({
  variant = 'default',
  verticalAlign = 'middle',
  ...props
}: Omit<ComponentProps<'td'>, 'className' | 'style'> & {
  variant?: 'default' | 'muted' | 'mono' | 'muted-mono' | 'muted-small'
  verticalAlign?: 'middle' | 'top'
}) {
  const variantClasses = {
    default: '',
    muted: 'text-text-muted',
    mono: 'font-mono text-[12px]',
    'muted-mono': 'text-text-muted font-mono text-[11px]',
    'muted-small': 'text-text-muted text-[12px]',
  }[variant]
  return (
    <td
      className={cn(
        'first:pl-page-gutter last:pr-page-gutter px-3 py-2.5 [&:has([role=checkbox])]:pr-0',
        verticalAlign === 'middle' ? 'align-middle' : 'align-top',
        variantClasses,
      )}
      {...props}
    />
  )
}
