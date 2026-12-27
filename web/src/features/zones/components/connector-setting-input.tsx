import { useId } from 'react'
import type { RecordOption, RecordOptionValue } from '@/lib/api/openapi.gen'
import { FieldShell } from '@/components/forms/field-shell'
import { fieldMessageIds } from '@/components/forms/field-message-ids'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'

type SettingField = Pick<
  RecordOption,
  'key' | 'label' | 'kind' | 'options' | 'description' | 'read_only'
>

export function ConnectorSettingInput({
  field,
  value,
  disabled,
  onChange,
  onBlur,
}: {
  field: SettingField
  value: RecordOptionValue | undefined
  disabled?: boolean
  onChange: (value: RecordOptionValue) => void
  onBlur?: () => void
}) {
  const id = useId()
  const locked = disabled || field.read_only
  if (field.kind === 'boolean')
    return (
      <label
        className="text-text-muted flex items-center gap-1.5 text-[10.5px]"
        title={field.description}
      >
        <input
          type="checkbox"
          className="accent-primary-deep size-3"
          checked={value?.boolean === true}
          disabled={locked}
          onBlur={onBlur}
          onChange={(event) => onChange({ boolean: event.target.checked })}
        />
        {field.label}
      </label>
    )

  if (field.kind === 'enum') {
    const { descriptionId } = fieldMessageIds(id, field.description)
    return (
      <FieldShell
        fieldId={id}
        label={field.label}
        description={field.description}
      >
        <Select
          value={value?.string ?? ''}
          disabled={locked}
          onValueChange={(string) => onChange({ string })}
        >
          <SelectTrigger
            id={id}
            aria-describedby={descriptionId}
            onBlur={onBlur}
          >
            <SelectValue placeholder="Select an option" />
          </SelectTrigger>
          <SelectContent>
            {field.options?.map(({ value, label }) => (
              <SelectItem key={value} value={value}>
                {label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </FieldShell>
    )
  }

  return (
    <label
      className="text-text-muted grid gap-1 text-[11px]"
      title={field.description}
    >
      {field.label}
      {field.kind === 'string_list' ? (
        <Textarea
          value={value?.string_list?.join('\n') ?? ''}
          disabled={locked}
          onBlur={onBlur}
          onChange={(event) =>
            onChange({ string_list: event.target.value.split('\n') })
          }
        />
      ) : field.kind === 'integer' ? (
        <Input
          type="number"
          value={value?.integer ?? ''}
          disabled={locked}
          onBlur={onBlur}
          onChange={(event) => {
            const integer = event.target.valueAsNumber
            if (Number.isSafeInteger(integer)) onChange({ integer })
          }}
        />
      ) : (
        <Input
          value={value?.string ?? ''}
          disabled={locked}
          onBlur={onBlur}
          onChange={(event) => onChange({ string: event.target.value })}
        />
      )}
    </label>
  )
}
