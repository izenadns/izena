import { useStore } from '@tanstack/react-form'
import { useLayoutEffect } from 'react'
import { dnsMutationError } from '../mutation-error'
import { useDnsFormSubmission } from '../hooks/use-dns-form-submission'
import { FieldShell } from '@/components/forms/field-shell'
import { FormSelect } from '@/components/forms/form-select'
import {
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useServerCapabilities } from '@/features/servers/queries'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import {
  FormSheet,
  FormSheetBody,
  FormSheetForm,
} from '@/components/forms/form-sheet'
import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import { SheetFooter } from '@/components/ui/sheet'
import type { Server } from '@/features/servers/api'
import { isApiError } from '@/lib/api/errors'
import type { ZoneKindOption } from '@/lib/api/openapi.gen'
import type { Zone } from '../api'
import { useCreateZone } from '../queries'
import { parseZoneSetting, validateZoneSetting } from '../validation'
import { ZoneSettingField } from './zone-form-fields'

export function CentralZoneFormSheet({
  environmentId,
  initialServerId,
  servers,
  onClose,
  onCreated,
}: {
  environmentId: string
  initialServerId: string
  servers: Server[]
  onClose: () => void
  onCreated: (serverId: string, zone: Zone) => void
}) {
  const create = useCreateZone()
  const submit = useDnsFormSubmission('zone list')
  const apiError = isApiError(create.error) ? create.error : undefined
  const form = useAppForm({
    defaultValues: {
      serverId: initialServerId,
      name: '',
      kind: '',
      settings: {} as Record<string, string>,
    },
    onSubmit: async ({ value }) => {
      const kind = selectedKind(options, value.kind)
      if (!kind || value.serverId !== serverId) return
      const settings: Record<string, string[]> = {}
      for (const field of kind.fields) {
        const values = parseZoneSetting(value.settings[field.key] ?? '')
        if (values.length) settings[field.key] = values
      }
      await submit(
        () =>
          create.mutateAsync({
            environmentId: environmentId,
            serverId: value.serverId,
            data: {
              name: value.name.trim(),
              kind: kind.id,
              ...(Object.keys(settings).length ? { settings } : {}),
            },
          }),
        (zone) => onCreated(value.serverId, zone),
      )
    },
  })

  const serverId: string = useStore(
    form.store,
    (state) => state.values.serverId,
  )
  const draftKind = useStore(form.store, (state) => state.values.kind)
  const allowed = servers.some((server) => server.id === serverId)
  useLayoutEffect(() => {
    if (!allowed) onClose()
  }, [allowed, onClose])
  const discovery = useServerCapabilities(
    environmentId,
    allowed ? serverId : '',
  )
  const options = discovery.isSuccess ? discovery.data.zone_kinds : []
  const kind = selectedKind(options, draftKind)

  const close = () => {
    if (create.isPending) return
    create.reset()
    onClose()
  }

  if (!allowed) return null
  return (
    <FormSheet
      open
      onOpenChange={(open) => {
        if (!open) close()
      }}
      title="New zone"
      closeDisabled={create.isPending}
      error={
        create.isError ? (
          <MutationErrorAlert
            failed={create.isError}
            error={undefined}
            title="Zone creation error"
            fallback={dnsMutationError(create.error, 'zone list')}
          />
        ) : null
      }
    >
      <FormSheetForm onSubmit={() => form.handleSubmit()}>
        <form.AppForm>
          <form.FormFields>
            <FormSheetBody>
              <form.AppField
                name="serverId"
                listeners={{
                  onChange: () => {
                    create.reset()
                    form.setFieldValue('kind', '')
                    form.setFieldValue('settings', {})
                  },
                }}
                validators={{
                  onChange: ({ value }) =>
                    !value ? 'Choose a DNS connection.' : undefined,
                }}
              >
                {(field) => (
                  <field.SelectField
                    label="DNS connection"
                    options={servers.map((server) => ({
                      value: server.id,
                      label: server.name,
                    }))}
                  />
                )}
              </form.AppField>
              <form.AppField
                name="name"
                validators={{
                  onChange: ({ value }) =>
                    !value.trim() ? 'Enter a zone name.' : undefined,
                }}
              >
                {(field) => (
                  <field.TextField
                    label="Zone name"
                    placeholder="example.test"
                    autoComplete="off"
                    maxLength={255}
                    error={apiError?.fieldErrors.name}
                  />
                )}
              </form.AppField>
              <form.AppField name="kind">
                {(field) => (
                  <FieldShell fieldId="kind" label="Zone kind">
                    <FormSelect
                      value={kind?.id ?? ''}
                      onValueChange={(value) => {
                        if (value === kind?.id) return
                        field.handleChange(value)
                        form.setFieldValue('settings', {})
                      }}
                      disabled={!kind}
                    >
                      <SelectTrigger id="kind">
                        <SelectValue
                          placeholder={
                            discovery.isPending
                              ? 'Reading zone kinds…'
                              : 'No zone kinds available'
                          }
                        />
                      </SelectTrigger>
                      <SelectContent>
                        {options.map(({ id, label }) => (
                          <SelectItem key={id} value={id}>
                            {label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </FormSelect>
                  </FieldShell>
                )}
              </form.AppField>
              {discovery.isError ? (
                <div className="space-y-2" role="status">
                  <p className="secondary-note">
                    Server capabilities are unavailable.
                  </p>
                  <Button
                    type="button"
                    variant="outline"
                    size="compact"
                    onClick={() => void discovery.refetch()}
                  >
                    Retry capabilities
                  </Button>
                </div>
              ) : null}
              {kind?.fields.map((descriptor) => (
                <form.AppField
                  key={`${kind.id}:${descriptor.key}`}
                  name={`settings.${descriptor.key}`}
                  validators={{
                    onChange: ({ value }) =>
                      validateZoneSetting(descriptor, value ?? ''),
                    onSubmit: ({ value }) =>
                      validateZoneSetting(descriptor, value ?? ''),
                  }}
                >
                  {() => <ZoneSettingField descriptor={descriptor} />}
                </form.AppField>
              ))}
            </FormSheetBody>
            <SheetFooter>
              <Button
                type="button"
                variant="secondary"
                onClick={close}
                disabled={create.isPending}
              >
                Cancel
              </Button>
              <form.SubmitButton disabled={!kind}>
                {create.isPending ? 'Creating…' : 'Create zone'}
              </form.SubmitButton>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}

function selectedKind(options: ZoneKindOption[], preferred: string) {
  return options.find(({ id }) => id === preferred) ?? options[0]
}
