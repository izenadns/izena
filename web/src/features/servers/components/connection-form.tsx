import type { ReactNode } from 'react'
import { FieldShell } from '@/components/forms/field-shell'
import { fieldMessageIds } from '@/components/forms/field-message-ids'
import { FormSheetBody, FormSheetForm } from '@/components/forms/form-sheet'
import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import { SheetFooter } from '@/components/ui/sheet'
import { Textarea } from '@/components/ui/textarea'
import type {
  Server,
  ServerConnectionConfiguration,
  ServerProvider,
} from '../api'

export function ConnectionForm({
  provider,
  server,
  visible,
  attachTo,
  picker,
  fieldErrors,
  pending,
  onClose,
  onSave,
}: {
  provider: ServerProvider
  visible: boolean
  attachTo: string | undefined
  server: Pick<Server, 'name' | 'settings' | 'configured_fields'> | undefined
  picker: ReactNode
  fieldErrors: Readonly<Record<string, string>> | undefined
  pending: boolean
  onClose: () => void
  onSave: (
    name: string,
    nameChanged: boolean,
    connection: ServerConnectionConfiguration,
  ) => Promise<void>
}) {
  const editing = server !== undefined
  const visibleFields = provider.fields.filter(
    (field) => !editing || field.editable,
  )
  const form = useAppForm({
    defaultValues: {
      name: server?.name ?? '',
      confirmed: false,
      fields: Object.fromEntries(
        visibleFields.map((field) => [
          field.key,
          field.write_only
            ? ''
            : ((editing ? server.settings[field.key] : field.default_value) ??
              ''),
        ]),
      ),
      clear: {} as Record<string, boolean>,
    },
    onSubmit: async ({ value, formApi }) => {
      if (attachTo && !value.confirmed) return
      const settings: Record<string, string> = {}
      const secrets: Record<string, string> = {}
      for (const field of visibleFields) {
        const cleared = editing && field.clear_label && value.clear[field.key]
        if (
          editing &&
          !cleared &&
          !formApi.getFieldMeta(`fields.${field.key}`)?.isDirty
        )
          continue
        const entered = value.fields[field.key] ?? ''
        const input =
          field.secret || field.input === 'textarea' ? entered : entered.trim()
        const destination = field.secret ? secrets : settings
        if (cleared || input !== '')
          destination[field.key] = cleared ? '' : input
      }
      await onSave(
        value.name.trim(),
        Boolean(formApi.getFieldMeta('name')?.isDirty),
        {
          provider: provider.id,
          ...(Object.keys(settings).length ? { settings } : {}),
          ...(Object.keys(secrets).length ? { secrets } : {}),
        },
      )
    },
  })

  // Keep the draft when changing tabs without duplicating endpoint field IDs.
  if (!visible) return null
  return (
    <FormSheetForm autoComplete="off" onSubmit={() => form.handleSubmit()}>
      <form.AppForm>
        <form.FormFields>
          <FormSheetBody>
            {picker}
            <form.AppField
              name="name"
              validators={{
                onChange: ({ value }) =>
                  !value.trim() ? 'Enter a connection name.' : undefined,
              }}
            >
              {(field) => (
                <field.TextField
                  label="Friendly name"
                  autoComplete="off"
                  maxLength={200}
                  error={fieldErrors?.name}
                />
              )}
            </form.AppField>
            {visibleFields.map((descriptor) => {
              const label =
                editing && descriptor.write_only
                  ? `Replace ${descriptor.label} (optional)`
                  : descriptor.label
              const required = !editing && descriptor.required
              const section = descriptor.secret ? 'secrets' : 'settings'
              const apiError =
                fieldErrors?.[`connection.${section}.${descriptor.key}`] ??
                fieldErrors?.[descriptor.key]
              const allowClear =
                descriptor.clear_label &&
                server?.configured_fields?.includes(descriptor.key)
              return (
                <form.AppField
                  key={descriptor.key}
                  name={`fields.${descriptor.key}`}
                  validators={{
                    onChange: ({ value }) =>
                      required && !(descriptor.secret ? value : value?.trim())
                        ? `Enter ${descriptor.label.toLowerCase()}.`
                        : undefined,
                  }}
                >
                  {(field) => {
                    if (descriptor.input !== 'textarea') {
                      return (
                        <field.TextField
                          label={label}
                          type={descriptor.input}
                          aria-required={required}
                          autoComplete={
                            descriptor.input === 'url' ? 'url' : 'off'
                          }
                          spellCheck={false}
                          maxLength={descriptor.max_length}
                          placeholder={descriptor.placeholder}
                          description={descriptor.description}
                          error={apiError}
                        />
                      )
                    }
                    const id = field.name
                    const error = apiError ?? field.state.meta.errors[0]
                    const { descriptionId, errorId } = fieldMessageIds(
                      id,
                      descriptor.description,
                      error,
                    )
                    return (
                      <form.AppField name={`clear.${descriptor.key}`}>
                        {(clear) => (
                          <FieldShell
                            fieldId={id}
                            label={label}
                            description={descriptor.description}
                            error={error}
                          >
                            <Textarea
                              id={id}
                              value={field.state.value ?? ''}
                              onBlur={field.handleBlur}
                              onChange={(event) =>
                                field.handleChange(event.target.value)
                              }
                              placeholder={descriptor.placeholder}
                              maxLength={descriptor.max_length}
                              autoComplete="off"
                              disabled={clear.state.value === true}
                              aria-required={required}
                              aria-invalid={Boolean(error) || undefined}
                              aria-describedby={
                                [descriptionId, errorId]
                                  .filter(Boolean)
                                  .join(' ') || undefined
                              }
                            />
                            {allowClear ? (
                              <label className="text-text-muted flex items-start gap-2 text-[11px]">
                                <input
                                  type="checkbox"
                                  className="accent-primary-deep mt-0.5 size-3.5"
                                  checked={clear.state.value === true}
                                  onChange={(event) =>
                                    clear.handleChange(event.target.checked)
                                  }
                                  aria-describedby={
                                    descriptor.clear_description
                                      ? `${id}-clear-description`
                                      : undefined
                                  }
                                  aria-label={descriptor.clear_label}
                                />
                                <span>
                                  <span className="text-foreground block font-semibold">
                                    {descriptor.clear_label}
                                  </span>
                                  {descriptor.clear_description ? (
                                    <span
                                      id={`${id}-clear-description`}
                                      className="text-text-faint block"
                                    >
                                      {descriptor.clear_description}
                                    </span>
                                  ) : null}
                                </span>
                              </label>
                            ) : null}
                          </FieldShell>
                        )}
                      </form.AppField>
                    )
                  }}
                </form.AppField>
              )
            })}
            {attachTo ? (
              <form.Field name="confirmed">
                {(field) => (
                  <label className="secondary-note flex items-start gap-2">
                    <input
                      type="checkbox"
                      className="accent-primary-deep mt-1"
                      checked={field.state.value}
                      onChange={(event) =>
                        field.handleChange(event.target.checked)
                      }
                    />
                    I confirm this endpoint and {attachTo} use one writable
                    store, see writes immediately and cannot write to
                    independent copies. Each transfer address reaches the same
                    supplier from every endpoint.
                  </label>
                )}
              </form.Field>
            ) : null}
          </FormSheetBody>
          <SheetFooter>
            <Button
              type="button"
              variant="secondary"
              onClick={onClose}
              disabled={pending}
            >
              Cancel
            </Button>
            <form.Subscribe selector={(state) => state.values.confirmed}>
              {(confirmed) => (
                <form.SubmitButton disabled={Boolean(attachTo && !confirmed)}>
                  {attachTo
                    ? 'Add endpoint'
                    : editing
                      ? 'Save connection'
                      : 'Add connection'}
                </form.SubmitButton>
              )}
            </form.Subscribe>
          </SheetFooter>
        </form.FormFields>
      </form.AppForm>
    </FormSheetForm>
  )
}
