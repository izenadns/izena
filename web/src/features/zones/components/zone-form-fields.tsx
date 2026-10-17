import { fieldMessageIds } from '@/components/forms/field-message-ids'
import { FieldShell } from '@/components/forms/field-shell'
import { useFieldContext } from '@/components/forms/form-context'
import { Textarea } from '@/components/ui/textarea'
import type { ZoneKind } from '../zone-kinds'

const nameserverDescription =
  'Separate names with spaces, commas, or new lines.'
const masterDescription =
  'Provide at least one upstream master address, separated by spaces, commas, or new lines.'

export function ZoneNameserversField({
  kind,
  id = 'nameservers',
}: {
  kind: ZoneKind
  id?: string
}) {
  const field = useFieldContext<string>()
  const error = field.state.meta.errors[0]
  const secondary = kind === 'secondary'
  const description = secondary ? masterDescription : nameserverDescription
  const { descriptionId, errorId } = fieldMessageIds(id, description, error)

  return (
    <FieldShell
      fieldId={id}
      label={
        secondary ? 'Master addresses (required)' : 'Nameservers (optional)'
      }
      description={description}
      error={error}
    >
      <Textarea
        id={id}
        value={field.state.value}
        onBlur={field.handleBlur}
        onChange={(event) => field.handleChange(event.target.value)}
        placeholder={
          secondary
            ? '192.0.2.53\n2001:db8::53'
            : 'ns1.example.test\nns2.example.test'
        }
        maxLength={8192}
        aria-invalid={error ? true : undefined}
        aria-describedby={
          [descriptionId, errorId].filter(Boolean).join(' ') || undefined
        }
      />
    </FieldShell>
  )
}
