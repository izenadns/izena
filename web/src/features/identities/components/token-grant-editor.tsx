import { FormSelect } from '@/components/forms/form-select'
import { CheckboxDropdown } from '@/components/forms/checkbox-dropdown'
import { retainSelectedOptions } from '@/components/forms/retain-selected-options'
import {
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useServerInventory } from '@/features/servers/queries'
import { ZoneChoiceStatus } from '@/features/zones/components/zone-choice-status'
import { useAuthorizedZoneCatalog } from '@/features/zones/hooks/use-authorized-zone-catalog'
import { zoneChoiceOptions } from '@/features/zones/zone-choice-options'
import { type TokenGrantDraft } from '../personal-token-draft'

export function TokenGrantEditor({
  value,
  environments,
  disabled,
  onChange,
}: {
  value: TokenGrantDraft
  environments: { id: string; name: string }[]
  disabled: boolean
  onChange: (value: TokenGrantDraft) => void
}) {
  const zones = useAuthorizedZoneCatalog(
    value.environmentId,
    value.scope === 'zones',
  )
  const servers = useServerInventory(
    value.scope === 'servers' ? value.environmentId : '',
  )
  const serverItems = servers.data?.items ?? []
  const serverOptions = retainSelectedOptions(
    serverItems.map((server) => ({ value: server.id, label: server.name })),
    value.selectedServers,
    (id) => ({ value: id, label: `Unavailable server · ${id}` }),
  )
  const zoneOptions = zoneChoiceOptions(
    zones.items,
    value.selectedTargets,
    zones.servers,
  )
  const environmentOptions = retainSelectedOptions(
    environments.map((environment) => ({
      value: environment.id,
      label: environment.name,
    })),
    value.environmentId ? [value.environmentId] : [],
    (id) => ({ value: id, label: `Unavailable environment · ${id}` }),
  )
  const serverChoicesUnavailable = servers.isError
  return (
    <fieldset className="grid gap-3" disabled={disabled}>
      <label className="field-stack">
        <span className="label">Environment</span>
        <FormSelect
          disabled={disabled}
          value={value.environmentId}
          onValueChange={(environmentId) =>
            onChange({
              ...value,
              environmentId,
              selectedServers: [],
              selectedTargets: [],
            })
          }
        >
          <SelectTrigger aria-label="Environment">
            <SelectValue placeholder="Choose an environment" />
          </SelectTrigger>
          <SelectContent>
            {environmentOptions.map((environment) => (
              <SelectItem key={environment.value} value={environment.value}>
                {environment.label}
              </SelectItem>
            ))}
          </SelectContent>
        </FormSelect>
      </label>
      <label className="field-stack">
        <span className="label">Role</span>
        <FormSelect
          disabled={disabled}
          value={value.role}
          onValueChange={(role) =>
            onChange({
              ...value,
              role: role as TokenGrantDraft['role'],
            })
          }
        >
          <SelectTrigger aria-label="Role">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {[
              'viewer',
              'operator',
              'admin',
              ...(value.scope !== 'zones' ? ['owner'] : []),
            ].map((role) => (
              <SelectItem key={role} value={role}>
                {role[0]?.toUpperCase()}
                {role.slice(1)}
              </SelectItem>
            ))}
          </SelectContent>
        </FormSelect>
      </label>
      <label className="field-stack">
        <span className="label">Scope</span>
        <FormSelect
          disabled={disabled}
          value={value.scope}
          onValueChange={(scope) =>
            onChange({
              ...value,
              scope: scope as TokenGrantDraft['scope'],
              role:
                scope === 'zones' && value.role === 'owner'
                  ? 'admin'
                  : value.role,
              selectedTargets: scope === 'servers' ? [] : value.selectedTargets,
              selectedServers: scope === 'zones' ? [] : value.selectedServers,
            })
          }
        >
          <SelectTrigger aria-label="Scope">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="environment">
              Everything in this environment
            </SelectItem>
            <SelectItem value="servers">Selected servers</SelectItem>
            <SelectItem value="zones">Selected zones</SelectItem>
          </SelectContent>
        </FormSelect>
      </label>
      {value.scope === 'servers' ? (
        <>
          {serverChoicesUnavailable ? (
            <p role="alert" className="field-error">
              Server choices are unavailable. Refresh the page and try again.
            </p>
          ) : null}
          <CheckboxDropdown
            label="Choose servers"
            options={serverOptions}
            selected={value.selectedServers}
            onChange={(selectedServers) =>
              onChange({ ...value, selectedServers })
            }
            disabled={disabled || servers.isPending || !value.environmentId}
            emptyLabel={
              value.environmentId
                ? 'No accessible servers'
                : 'Choose an environment first'
            }
          />
        </>
      ) : null}
      {value.scope === 'zones' ? (
        <>
          <CheckboxDropdown
            label="Choose zones"
            options={zoneOptions}
            selected={value.selectedTargets}
            onChange={(selectedTargets) =>
              onChange({ ...value, selectedTargets })
            }
            disabled={disabled || zones.isPending || !value.environmentId}
            emptyLabel={
              value.environmentId
                ? 'No accessible zones'
                : 'Choose an environment first'
            }
          />
          <ZoneChoiceStatus zones={zones} disabled={disabled} />
        </>
      ) : null}
    </fieldset>
  )
}
