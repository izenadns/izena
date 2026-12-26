import { RouterProvider } from '@tanstack/react-router'
import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { getRouter } from '../../src/app/router'
import {
  ResourceIndex,
  ResourceIndexItem,
} from '../../src/components/collections/resource-index'
import { SearchFilterBar } from '../../src/components/collections/search-filter-bar'
import {
  ChartLegend,
  useChartHighlight,
} from '../../src/components/data-display/chart-legend'
import {
  DonutChart,
  type DonutChartSlice,
} from '../../src/components/data-display/donut-chart'
import { TreemapChart } from '../../src/components/data-display/treemap-chart'
import { useToast } from '../../src/components/feedback/use-toast'
import { DataPageShell } from '../../src/components/layout/data-page-shell'
import {
  WorkbenchInspector,
  WorkbenchLayout,
  WorkbenchMain,
  WorkbenchViewport,
} from '../../src/components/layout/workbench-layout'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '../../src/components/ui/table'

const items = [
  { key: 'one', label: 'One', value: 60, share: '60%', color: 'blue' },
  { key: 'two', label: 'Two', value: 35, share: '35%', color: 'red' },
  { key: 'three', label: 'Three', value: 5, share: '5%', color: 'green' },
  { key: 'none', label: 'None', value: 0, share: '0%', color: 'gray' },
]

function Controls() {
  const notify = useToast()
  const [value, setValue] = useState('')
  const highlight = useChartHighlight(items)
  const chart = {
    activeKey: highlight.activeKey,
    onActiveChange: highlight.setPreviewKey,
    renderTooltip: ({ label, value }: DonutChartSlice) => (
      <span>
        {label} {value}
      </span>
    ),
  }
  return (
    <WorkbenchViewport>
      <WorkbenchLayout>
        <ResourceIndex
          label="Resources"
          controls={
            <SearchFilterBar
              layout="sidebar"
              onClearFilters={() => setValue('')}
              filters={[
                {
                  id: 'filter',
                  type: 'text',
                  label: 'Filter',
                  value,
                  onValueChange: async (value) => setValue(value),
                },
              ]}
            />
          }
        >
          {['First', 'Second'].map((title, i) => (
            <ResourceIndexItem
              key={title}
              title={title}
              detail="Ready"
              metadata={
                i === 0 ? ['Left', 'Right'] : ['Left', 'Middle', 'Right']
              }
              status={{ tone: 'success', label: 'Available' }}
              onClick={() => notify({ title, description: 'a'.repeat(200) })}
            />
          ))}
        </ResourceIndex>
        <WorkbenchMain>
          <DataPageShell scrollMode="workbench" title="Results">
            <Table scrollParent="desktop">
              <TableHeader sticky="desktop">
                <TableRow>
                  <TableHead>Name</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {Array.from({ length: 40 }, (_, i) => (
                  <TableRow key={i}>
                    <TableCell>Row {i + 1}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </DataPageShell>
        </WorkbenchMain>
        <WorkbenchInspector>
          <TreemapChart items={items} ariaLabel="Tiles" {...chart} />
          <DonutChart
            slices={items}
            ariaLabel="Ring"
            {...chart}
            centerValue={100}
            centerCaption="Total"
          />
          <ChartLegend highlight={highlight} />
        </WorkbenchInspector>
      </WorkbenchLayout>
    </WorkbenchViewport>
  )
}

// Mount the controls in the real shell without registering a product route.
const router = getRouter()
router.routesById['/'].update({ component: Controls })
createRoot(document.getElementById('root')!).render(
  <RouterProvider router={router} />,
)
