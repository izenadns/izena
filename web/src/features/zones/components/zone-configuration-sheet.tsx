import { ConnectorSettingInput } from '@/components/forms/connector-setting-input'
import {
  FormSheet,
  FormSheetBody,
  FormSheetForm,
} from '@/components/forms/form-sheet'
import { SheetFooter } from '@/components/ui/sheet'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import {
  getGetZoneSettingsQueryKey,
  useGetZoneSettings,
  usePatchZoneSettings,
  type RecordOptionValue,
  type ZoneSettingField,
} from '@/lib/api/openapi.gen'
import { useStore } from '@tanstack/react-form'
import { useQueryClient } from '@tanstack/react-query'
import { invalidateZones } from '../queries'

export type ZoneConfigurationTarget = {
  environmentId: string
  serverId: string
  zoneId: string
  zoneName: string
  fields: ZoneSettingField[]
  canManage: boolean
}

export function ZoneConfigurationSheet({
  environmentId,
  serverId,
  zoneId,
  zoneName,
  fields,
  canManage,
  onClose,
}: ZoneConfigurationTarget & { onClose: () => void }) {
  const queryClient = useQueryClient()
  const settings = useGetZoneSettings(environmentId, serverId, zoneId)
  const mutation = usePatchZoneSettings()
  const form = useAppForm({
    defaultValues: { changes: {} as Record<string, RecordOptionValue | null> },
    onSubmit: async ({ value }) => {
      if (!canManage || !settings.isSuccess) return
      const set: Record<string, RecordOptionValue> = {}
      const reset: string[] = []
      for (const field of fields) {
        if (field.read_only) continue
        const change = value.changes[field.key]
        if (change === null && field.resettable) reset.push(field.key)
        else if (change) set[field.key] = change
      }
      if (Object.keys(set).length === 0 && reset.length === 0) return
      try {
        const current = await mutation.mutateAsync({
          environmentId,
          serverId,
          zoneId,
          data: { set, reset },
        })
        queryClient.setQueryData(
          getGetZoneSettingsQueryKey(environmentId, serverId, zoneId),
          current,
        )
        await invalidateZones(queryClient, environmentId, serverId, zoneId)
        onClose()
      } catch {
        // The draft stays open with the mutation's error.
      }
    },
  })
  const changes = useStore(form.store, (state) => state.values.changes)
  const pending = useStore(form.store, (state) => state.isSubmitting)

  const close = () => {
    if (!pending) onClose()
  }

  return (
    <FormSheet
      title={canManage ? `Configure ${zoneName}` : `Settings for ${zoneName}`}
      closeDisabled={pending}
      onOpenChange={(open) => {
        if (!open) close()
      }}
      error={
        <MutationErrorAlert
          failed={mutation.isError}
          error={mutation.error}
          title="Zone settings could not be saved"
          fallback="The connector could not save the settings."
        />
      }
    >
      <FormSheetForm onSubmit={() => form.handleSubmit()}>
        <FormSheetBody>
          {settings.isPending ? (
            <p className="secondary-note" role="status">
              Reading settings…
            </p>
          ) : settings.isError ? (
            <div className="space-y-2" role="status">
              <p className="secondary-note">Zone settings could not be read.</p>
              <Button
                type="button"
                variant="outline"
                size="compact"
                onClick={() => void settings.refetch()}
              >
                Try again
              </Button>
            </div>
          ) : (
            fields.map((field) => {
              const change = changes[field.key]
              const value =
                change === undefined
                  ? settings.data.values[field.key]
                  : (change ?? undefined)
              return (
                <div className="space-y-1" key={field.key}>
                  <ConnectorSettingInput
                    field={field}
                    value={value}
                    disabled={!canManage || pending}
                    onChange={(value) =>
                      form.setFieldValue('changes', {
                        ...changes,
                        [field.key]: value,
                      })
                    }
                  />
                  {value === undefined ? (
                    <p className="secondary-note-compact">Unset</p>
                  ) : null}
                  {canManage &&
                  !field.read_only &&
                  field.resettable &&
                  value !== undefined ? (
                    <Button
                      type="button"
                      variant="outline"
                      size="compact"
                      disabled={pending}
                      onClick={() =>
                        form.setFieldValue('changes', {
                          ...changes,
                          [field.key]: null,
                        })
                      }
                    >
                      Reset {field.label}
                    </Button>
                  ) : null}
                </div>
              )
            })
          )}
        </FormSheetBody>
        <SheetFooter>
          <Button
            type="button"
            variant="secondary"
            onClick={close}
            disabled={pending}
          >
            {canManage ? 'Cancel' : 'Close'}
          </Button>
          {canManage ? (
            <Button
              type="submit"
              disabled={
                pending ||
                !settings.isSuccess ||
                Object.keys(changes).length === 0
              }
            >
              {pending ? 'Saving…' : 'Save settings'}
            </Button>
          ) : null}
        </SheetFooter>
      </FormSheetForm>
    </FormSheet>
  )
}
