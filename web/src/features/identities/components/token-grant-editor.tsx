import { FormSelect } from '@/components/forms/form-select'
import { retainSelectedOptions } from '@/components/forms/retain-selected-options'
import {
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { grantCatalog } from '@/features/access/product-grants'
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
  const { selection } = grantCatalog
  const environmentOptions = retainSelectedOptions(
    environments.map((environment) => ({
      value: environment.id,
      label: environment.name,
    })),
    value.environmentId ? [value.environmentId] : [],
    (id) => ({ value: id, label: `Unavailable environment · ${id}` }),
  )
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
              selectedParents: [],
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
              ...(value.scope !== 'items' ? ['owner'] : []),
            ].map((role) => (
              <SelectItem key={role} value={role}>
                {role[0]?.toUpperCase()}
                {role.slice(1)}
              </SelectItem>
            ))}
          </SelectContent>
        </FormSelect>
      </label>
      {selection ? (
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
                  scope === 'items' && value.role === 'owner'
                    ? 'admin'
                    : value.role,
                selectedTargets:
                  scope === 'parents' ? [] : value.selectedTargets,
                selectedParents: scope === 'items' ? [] : value.selectedParents,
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
              <SelectItem value="parents">
                Selected {selection.parent}s
              </SelectItem>
              <SelectItem value="items">Selected {selection.item}s</SelectItem>
            </SelectContent>
          </FormSelect>
        </label>
      ) : null}
      {selection && value.scope === 'parents' ? (
        <selection.ParentPicker
          environmentId={value.environmentId}
          selected={value.selectedParents}
          onChange={(selectedParents) =>
            onChange({ ...value, selectedParents })
          }
          disabled={disabled}
        />
      ) : null}
      {selection && value.scope === 'items' ? (
        <selection.ItemPicker
          environmentId={value.environmentId}
          selected={value.selectedTargets}
          onChange={(selectedTargets) =>
            onChange({ ...value, selectedTargets })
          }
          disabled={disabled}
        />
      ) : null}
    </fieldset>
  )
}
