import type { ComponentPropsWithoutRef, ReactNode } from 'react'
import { useFieldContext } from './form-context'
import { FieldShell } from './field-shell'
import { fieldMessageIds } from './field-message-ids'
import { Input } from '@/components/ui/input'
interface TextFieldProps extends Omit<
  ComponentPropsWithoutRef<typeof Input>,
  'name'
> {
  label: ReactNode
  description?: ReactNode
  error?: ReactNode
}

export function TextField({
  label,
  description,
  error,
  ...props
}: TextFieldProps) {
  const field = useFieldContext<string>()
  const errors = field.state.meta.errors
  const visibleError = errors[0] ?? error
  const fieldId = String(field.name)
  const { descriptionId, errorId } = fieldMessageIds(
    fieldId,
    description,
    visibleError,
  )

  return (
    <FieldShell
      fieldId={fieldId}
      label={label}
      description={description}
      error={visibleError}
    >
      <Input
        {...props}
        id={fieldId}
        value={field.state.value}
        onBlur={field.handleBlur}
        onChange={(event) => field.handleChange(event.target.value)}
        aria-describedby={
          [descriptionId, errorId].filter(Boolean).join(' ') || undefined
        }
        aria-invalid={visibleError ? true : undefined}
      />
    </FieldShell>
  )
}
