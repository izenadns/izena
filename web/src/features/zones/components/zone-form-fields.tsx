import { fieldMessageIds } from '@/components/forms/field-message-ids'
import { FieldShell } from '@/components/forms/field-shell'
import { useFieldContext } from '@/components/forms/form-context'
import { Textarea } from '@/components/ui/textarea'
import type { ZoneCreationField } from '@/lib/api/openapi.gen'

export function ZoneSettingField({
  descriptor,
}: {
  descriptor: ZoneCreationField
}) {
  const field = useFieldContext<string>()
  const id = `zone-setting-${descriptor.key}`
  const error = field.state.meta.errors[0]
  const { description, label, placeholder, required } = descriptor
  const { descriptionId, errorId } = fieldMessageIds(id, description, error)

  return (
    <FieldShell
      fieldId={id}
      label={label}
      description={description}
      error={error}
    >
      <Textarea
        id={id}
        value={field.state.value ?? ''}
        onBlur={field.handleBlur}
        onChange={(event) => field.handleChange(event.target.value)}
        placeholder={placeholder}
        maxLength={8192}
        aria-required={required}
        aria-invalid={error ? true : undefined}
        aria-describedby={
          [descriptionId, errorId].filter(Boolean).join(' ') || undefined
        }
      />
    </FieldShell>
  )
}
