import { CheckboxDropdown } from '@/components/forms/checkbox-dropdown'
import type { PickerProps } from '@/features/access/grant-catalog'
import type { ResourceTarget } from '@/lib/api/openapi.gen'
import { targetFromKey, targetKey } from '@/lib/resources'
import { useAuthorizedZoneCatalog } from '../hooks/use-authorized-zone-catalog'
import { zoneChoiceOptions } from '../zone-choice-options'
import { ZoneChoiceStatus } from './zone-choice-status'

export function ZonePicker({
  environmentId,
  selected,
  disabled,
  onChange,
}: PickerProps<ResourceTarget>) {
  const zones = useAuthorizedZoneCatalog(environmentId)
  const values = selected.map(targetKey)
  return (
    <>
      <CheckboxDropdown
        label="Choose zones"
        options={zoneChoiceOptions(zones.items, values, zones.servers)}
        selected={values}
        onChange={(next) => onChange(next.map(targetFromKey))}
        disabled={disabled || zones.isPending || !environmentId}
        emptyLabel={
          environmentId ? 'No accessible zones' : 'Choose an environment first'
        }
      />
      <ZoneChoiceStatus zones={zones} disabled={disabled} />
    </>
  )
}
