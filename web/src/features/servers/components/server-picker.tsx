import { CheckboxDropdown } from '@/components/forms/checkbox-dropdown'
import { retainSelectedOptions } from '@/components/forms/retain-selected-options'
import type { PickerProps } from '@/features/access/grant-catalog'
import type { ResourceParent } from '@/lib/api/openapi.gen'
import { useServerInventory } from '../queries'
import { serverParent } from '../server-parent'

export function ServerPicker({
  environmentId,
  selected,
  disabled,
  onChange,
}: PickerProps<ResourceParent>) {
  const servers = useServerInventory(environmentId)
  const ids = selected.map((parent) => parent.id)
  const options = retainSelectedOptions(
    (servers.data?.items ?? []).map((server) => ({
      value: server.id,
      label: server.name,
    })),
    ids,
    (id) => ({ value: id, label: `Unavailable server · ${id}` }),
  )
  return (
    <>
      {servers.isError ? (
        <p role="alert" className="field-error">
          Server choices are unavailable. Refresh the page and try again.
        </p>
      ) : null}
      <CheckboxDropdown
        label="Choose servers"
        options={options}
        selected={ids}
        onChange={(next) => onChange(next.map(serverParent))}
        disabled={disabled || servers.isPending || !environmentId}
        emptyLabel={
          environmentId
            ? 'No accessible servers'
            : 'Choose an environment first'
        }
      />
    </>
  )
}
