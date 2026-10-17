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
import type { Zone } from '../api'
import { useCreateZone } from '../queries'
import { validateZoneNameservers } from '../validation'
import { zoneKindOptions } from '../zone-kinds'
import { ZoneNameserversField } from './zone-form-fields'

export function CentralZoneFormSheet({
  environmentId,
  servers,
  onClose,
  onCreated,
}: {
  environmentId: string
  servers: Server[]
  onClose: () => void
  onCreated: (serverId: string, zone: Zone) => void
}) {
  const create = useCreateZone()
  const apiError = isApiError(create.error) ? create.error : undefined
  const form = useAppForm({
    defaultValues: {
      serverId: servers[0]!.id,
      name: '',
      kind: 'native' as 'native' | 'primary' | 'secondary',
      nameservers: '',
    },
    validators: {
      onChange: ({ value }) => {
        const nameserverError = validateZoneNameservers(
          value.kind,
          value.nameservers,
        )
        return nameserverError
          ? { fields: { nameservers: nameserverError } }
          : undefined
      },
    },
    onSubmit: async ({ value }) => {
      const nameservers = value.nameservers.split(/[\s,]+/).filter(Boolean)
      try {
        const zone = await create.mutateAsync({
          environmentId: environmentId,
          serverId: value.serverId,
          data: {
            name: value.name.trim(),
            kind: value.kind,
            ...(nameservers.length ? { nameservers } : {}),
          },
        })
        onCreated(value.serverId, zone)
      } catch {
        // Keep the sheet open with the typed API error beside the draft.
      }
    },
  })

  const close = () => {
    if (create.isPending) return
    create.reset()
    onClose()
  }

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
            error={create.error}
            title="Zone request rejected"
            fallback="The zone request could not be completed. Refresh the zone list before retrying."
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
                validators={{
                  onChange: ({ value }) =>
                    !value ? 'Choose a PowerDNS server.' : undefined,
                }}
              >
                {(field) => (
                  <field.SelectField
                    label="PowerDNS server"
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
                  <field.SelectField
                    label="Zone kind"
                    options={zoneKindOptions}
                    description="PowerDNS controls the resulting authoritative behavior."
                  />
                )}
              </form.AppField>
              <form.AppField name="nameservers">
                {() => (
                  <form.Subscribe selector={(state) => state.values.kind}>
                    {(kind) => (
                      <ZoneNameserversField kind={kind} id="zone-nameservers" />
                    )}
                  </form.Subscribe>
                )}
              </form.AppField>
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
              <form.SubmitButton>
                {create.isPending ? 'Creating…' : 'Create zone'}
              </form.SubmitButton>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
