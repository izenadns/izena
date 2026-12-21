// @vitest-environment jsdom
import {
  cellSpanningFeature,
  createColumnHelper,
  createSortedRowModel,
  metaHelper,
  rowSortingFeature,
  sortFn_text,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { cleanup, render, screen, within } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it } from 'vite-plus/test'
import { DataTable, type DataTableColumnMeta } from './data-table'

afterEach(cleanup)

const features = tableFeatures({
  cellSpanningFeature,
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { text: sortFn_text },
  columnMeta: metaHelper<DataTableColumnMeta>(),
})
const data = [
  { group: 'Operators', name: 'Bravo', editable: true },
  { group: 'Operators', name: 'Alpha', editable: false },
]
const column = createColumnHelper<typeof features, (typeof data)[number]>()
const columns = column.columns([
  column.accessor('group', {
    header: 'Group',
    enableSorting: false,
    spanRows: true,
    cell: ({ row }) => row.original.group,
  }),
  column.accessor('name', {
    header: 'Name',
    sortFn: 'text',
    spanColumns: ({ row }) => (row.original.editable ? 1 : 2),
    cell: ({ row }) => row.original.name,
  }),
  column.display({
    id: 'actions',
    header: 'Actions',
    cell: () => <button type="button">Edit</button>,
  }),
])

function Directory() {
  const table = useTable({ features, data, columns, sortDescFirst: false })
  return <DataTable table={table} />
}

it('announces the primary sort and reorders rows with the keyboard', async () => {
  const user = userEvent.setup()
  render(<Directory />)
  const header = screen.getByRole('columnheader', { name: 'Name' })
  const sort = within(header).getByRole('button')
  expect(header).not.toHaveAttribute('aria-sort')
  await user.tab()
  expect(sort).toHaveFocus()
  await user.keyboard('{Enter}')
  expect(header).toHaveAttribute('aria-sort', 'ascending')
  expect(screen.getAllByRole('row')[1]).toHaveTextContent('Alpha')
  await user.keyboard(' ')
  expect(header).toHaveAttribute('aria-sort', 'descending')
  expect(screen.getAllByRole('row')[1]).toHaveTextContent('Bravo')
  await user.click(sort)
  expect(header).not.toHaveAttribute('aria-sort')
})

it('renders a shared group once and omits the covered action on a read-only row', () => {
  render(<Directory />)
  expect(screen.getByRole('cell', { name: 'Operators' })).toHaveAttribute(
    'rowspan',
    '2',
  )
  const readOnly = screen.getByRole('row', { name: 'Alpha' })
  expect(within(readOnly).getByRole('cell')).toHaveAttribute('colspan', '2')
  expect(screen.getAllByRole('button', { name: 'Edit' })).toHaveLength(1)
})
