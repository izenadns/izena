import type { ComponentProps } from 'react'
import {
  flexRender,
  type Cell_CellSpanning,
  type Column_RowSorting,
  type RowData,
  type Table as TableModel,
  type TableFeatures,
} from '@tanstack/react-table'

import {
  Table,
  TableActionHead,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'

export type DataTableColumnMeta = {
  head?: Pick<ComponentProps<typeof TableHead>, 'align' | 'column'>
  cell?: Pick<
    ComponentProps<typeof TableCell>,
    'align' | 'variant' | 'verticalAlign'
  >
  width?: 'intrinsic' | number
  minWidth?: number
}

export function DataTable<
  TFeatures extends TableFeatures & { columnMeta: DataTableColumnMeta },
  TData extends RowData,
>({
  table,
  scrollParent,
  sticky,
  ...props
}: {
  table: TableModel<TFeatures, TData>
  sticky?: ComponentProps<typeof TableHeader>['sticky']
} & Omit<ComponentProps<typeof Table>, 'children' | 'layout' | 'minWidth'>) {
  const columns = table.getAllLeafColumns().map((column) => ({
    id: column.id,
    meta: column.columnDef.meta as DataTableColumnMeta | undefined,
  }))
  const fixedLayout = columns.some(
    ({ meta }) => typeof meta?.width === 'number',
  )
  const minWidth = columns.reduce(
    (total, { meta }) =>
      total +
      (typeof meta?.width === 'number' ? meta.width : (meta?.minWidth ?? 0)),
    0,
  )
  return (
    <Table
      scrollParent={scrollParent ?? false}
      layout={fixedLayout ? 'fixed' : 'auto'}
      minWidth={minWidth}
      {...props}
    >
      <colgroup>
        {columns.map(({ id, meta }) => (
          <col
            key={id}
            className={meta?.width === 'intrinsic' ? 'w-px' : undefined}
            style={
              typeof meta?.width === 'number'
                ? { width: meta.width }
                : undefined
            }
          />
        ))}
      </colgroup>
      <TableHeader sticky={sticky ?? false}>
        {table.getHeaderGroups().map((group) => (
          <TableRow key={group.id}>
            {group.headers.map((header) => {
              const meta = header.column.columnDef.meta as
                | DataTableColumnMeta
                | undefined
              const sorting = header.column as Partial<
                Column_RowSorting<TFeatures, TData>
              >
              const canSort = sorting.getCanSort?.() ?? false
              const direction =
                sorting.getSortIndex?.() === 0 ? sorting.getIsSorted?.() : false
              const label = header.isPlaceholder
                ? null
                : flexRender(
                    header.column.columnDef.header,
                    header.getContext(),
                  )
              return meta?.head?.column === 'actions' ? (
                <TableActionHead key={header.id} />
              ) : (
                <TableHead
                  key={header.id}
                  colSpan={header.colSpan}
                  {...meta?.head}
                  aria-sort={
                    direction === 'asc'
                      ? 'ascending'
                      : direction === 'desc'
                        ? 'descending'
                        : undefined
                  }
                >
                  {canSort && !header.isPlaceholder ? (
                    <button
                      type="button"
                      className="table-sort-button"
                      onClick={() =>
                        sorting.toggleSorting!(
                          sorting.getSortIndex!() === 0 ? undefined : false,
                        )
                      }
                    >
                      {label}
                      <span aria-hidden="true">
                        {direction === 'desc'
                          ? '↓'
                          : direction === 'asc'
                            ? '↑'
                            : '↕'}
                      </span>
                    </button>
                  ) : (
                    label
                  )}
                </TableHead>
              )
            })}
          </TableRow>
        ))}
      </TableHeader>
      <TableBody>
        {table.getRowModel().rows.map((row) => (
          <TableRow key={row.id}>
            {row.getAllCells().map((cell) => {
              const span = cell as Partial<Cell_CellSpanning>
              if (span.getIsCovered?.()) return null
              const meta = cell.column.columnDef.meta as
                | DataTableColumnMeta
                | undefined
              return (
                <TableCell
                  key={cell.id}
                  colSpan={span.getColSpan?.()}
                  rowSpan={span.getRowSpan?.()}
                  {...meta?.cell}
                >
                  {flexRender(cell.column.columnDef.cell, cell.getContext())}
                </TableCell>
              )
            })}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
