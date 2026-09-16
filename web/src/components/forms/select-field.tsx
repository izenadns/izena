import { FormSelect } from '@/components/forms/form-select'
import type { ReactNode } from 'react'

import {
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useFieldContext } from './form-context'
import { FieldShell } from './field-shell'
import { fieldMessageIds } from './field-message-ids'

export function SelectField({
  label,
  options,
  description,
  disabled = false,
  placeholder = 'Choose an option',
}: {
  label: ReactNode
  options: readonly { value: string; label: string }[]
  description?: ReactNode
  disabled?: boolean
  placeholder?: string
}) {
  const field = useFieldContext<string>()
  const fieldId = String(field.name)
  const error = field.state.meta.errors[0]
  const { descriptionId, errorId } = fieldMessageIds(
    fieldId,
    description,
    error,
  )
  return (
    <FieldShell
      fieldId={fieldId}
      label={label}
      description={description}
      error={error}
    >
      <FormSelect
        value={field.state.value}
        onValueChange={field.handleChange}
        disabled={disabled}
      >
        <SelectTrigger
          id={fieldId}
          aria-describedby={
            [descriptionId, errorId].filter(Boolean).join(' ') || undefined
          }
          aria-invalid={error ? true : undefined}
        >
          <SelectValue placeholder={placeholder} />
        </SelectTrigger>
        <SelectContent>
          {options.map((option) => (
            <SelectItem key={option.value} value={option.value}>
              {option.label}
            </SelectItem>
          ))}
        </SelectContent>
      </FormSelect>
    </FieldShell>
  )
}
