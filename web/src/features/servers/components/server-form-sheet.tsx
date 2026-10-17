import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { useState } from 'react'

import {
  FormSheet,
  FormSheetBody,
  FormSheetForm,
} from '@/components/forms/form-sheet'
import { FieldShell } from '@/components/forms/field-shell'
import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/textarea'
import { SheetFooter } from '@/components/ui/sheet'
import { isApiError } from '@/lib/api/errors'
import type { Server, ServerPatch } from '../api'
import { useCreateServer, useUpdateServer } from '../queries'

function validateUrl(value: string): string | undefined {
  try {
    const url = new URL(value.trim())
    if (url.protocol !== 'http:' && url.protocol !== 'https:')
      return 'Use an http:// or https:// PowerDNS endpoint.'
    if (url.username || url.password || url.search || url.hash)
      return 'The endpoint cannot include credentials, a query, or a fragment.'
  } catch {
    return 'Enter a valid PowerDNS endpoint URL.'
  }
  return undefined
}

export function ServerFormSheet({
  environmentId,
  server,
  onClose,
  onSaved,
}: {
  environmentId: string
  server?: Server
  onClose: () => void
  onSaved?: () => void
}) {
  const create = useCreateServer()
  const update = useUpdateServer()
  const editing = server !== undefined
  const mutation = editing ? update : create
  const apiError = isApiError(mutation.error) ? mutation.error : undefined
  const [clearCaBundle, setClearCaBundle] = useState(false)
  const form = useAppForm({
    defaultValues: {
      name: server?.name ?? '',
      base_url: '',
      server_id: 'localhost',
      api_key: '',
      ca_bundle_pem: '',
    },
    onSubmit: async ({ value, formApi }) => {
      try {
        if (server) {
          const name = value.name.trim()
          const body: ServerPatch = {}
          if (formApi.getFieldMeta('name')?.isDirty) body.name = name
          if (value.api_key) body.api_key = value.api_key
          if (clearCaBundle) body.ca_bundle_pem = ''
          else if (value.ca_bundle_pem.trim())
            body.ca_bundle_pem = value.ca_bundle_pem
          if (Object.keys(body).length === 0) {
            close()
            return
          }
          await update.mutateAsync({
            environmentId: environmentId,
            serverId: server.id,
            data: body,
          })
        } else {
          await create.mutateAsync({
            environmentId: environmentId,
            data: {
              name: value.name.trim(),
              base_url: value.base_url.trim(),
              server_id: value.server_id.trim(),
              api_key: value.api_key,
              ...(value.ca_bundle_pem.trim()
                ? { ca_bundle_pem: value.ca_bundle_pem }
                : {}),
            },
          })
        }
        onSaved?.()
        close()
      } catch {
        // Keep the draft editable while the typed mutation error is shown.
      }
    },
  })
  const close = () => {
    if (mutation.isPending) return
    mutation.reset()
    onClose()
  }

  return (
    <FormSheet
      open
      onOpenChange={(open) => {
        if (!open) close()
      }}
      title={editing ? 'Edit connection' : 'Add PowerDNS connection'}
      closeDisabled={mutation.isPending}
      error={
        mutation.isError ? (
          <MutationErrorAlert
            failed={mutation.isError}
            error={mutation.error}
            title="Server request rejected"
            fallback="The server request could not be completed. Refresh the server list before retrying."
          />
        ) : null
      }
    >
      <FormSheetForm autoComplete="off" onSubmit={() => form.handleSubmit()}>
        <form.AppForm>
          <form.FormFields>
            <FormSheetBody>
              <form.AppField
                name="name"
                validators={{
                  onChange: ({ value }) =>
                    !value.trim() ? 'Enter a server name.' : undefined,
                }}
              >
                {(field) => (
                  <field.TextField
                    label="Friendly name"
                    autoComplete="off"
                    maxLength={200}
                    error={apiError?.fieldErrors.name}
                  />
                )}
              </form.AppField>
              {!editing ? (
                <>
                  <form.AppField
                    name="base_url"
                    validators={{ onChange: ({ value }) => validateUrl(value) }}
                  >
                    {(field) => (
                      <field.TextField
                        label="API base URL"
                        type="url"
                        placeholder="https://host:8081"
                        autoComplete="url"
                        error={apiError?.fieldErrors.base_url}
                        description="PowerDNS API origin. Omit /api/v1."
                      />
                    )}
                  </form.AppField>
                  <form.AppField
                    name="server_id"
                    validators={{
                      onChange: ({ value }) =>
                        !value.trim()
                          ? 'Enter the PowerDNS server identifier.'
                          : undefined,
                    }}
                  >
                    {(field) => (
                      <field.TextField
                        label="Server id"
                        autoComplete="off"
                        maxLength={255}
                        error={apiError?.fieldErrors.server_id}
                      />
                    )}
                  </form.AppField>
                </>
              ) : null}
              <form.AppField
                name="api_key"
                validators={{
                  onChange: ({ value }) =>
                    !editing && !value
                      ? 'Enter an API key for this server.'
                      : undefined,
                }}
              >
                {(field) => (
                  <field.TextField
                    label={editing ? 'Replace API key (optional)' : 'API key'}
                    aria-required={!editing}
                    type="password"
                    autoComplete="off"
                    spellCheck={false}
                    maxLength={4096}
                    error={apiError?.fieldErrors.api_key}
                    description="Sent as X-API-Key. Stored write-only and never displayed again."
                  />
                )}
              </form.AppField>
              <form.AppField name="ca_bundle_pem">
                {(field) => (
                  <FieldShell
                    fieldId="ca_bundle_pem"
                    label="Replace CA bundle (optional)"
                    description="Use this only for a private CA."
                  >
                    <Textarea
                      id="ca_bundle_pem"
                      value={field.state.value}
                      onBlur={field.handleBlur}
                      onChange={(event) =>
                        field.handleChange(event.target.value)
                      }
                      placeholder="-----BEGIN CERTIFICATE-----"
                      maxLength={65536}
                      autoComplete="off"
                      disabled={clearCaBundle}
                      aria-describedby="ca_bundle_pem-description"
                    />
                    {editing && server?.ca_bundle_configured ? (
                      <label className="text-text-muted flex items-start gap-2 text-[11px]">
                        <input
                          type="checkbox"
                          className="accent-primary-deep mt-0.5 size-3.5"
                          checked={clearCaBundle}
                          onChange={(event) => {
                            const checked = event.target.checked
                            setClearCaBundle(checked)
                            if (checked) field.handleChange('')
                          }}
                          aria-describedby="ca_bundle-clear-description"
                        />
                        <span>
                          <span className="text-foreground block font-semibold">
                            Use system trust
                          </span>
                          <span
                            id="ca_bundle-clear-description"
                            className="text-text-faint block"
                          >
                            Clear the stored private CA bundle and verify using
                            the system trust store.
                          </span>
                        </span>
                      </label>
                    ) : null}
                  </FieldShell>
                )}
              </form.AppField>
            </FormSheetBody>
            <SheetFooter>
              <Button
                type="button"
                variant="secondary"
                onClick={close}
                disabled={mutation.isPending}
              >
                Cancel
              </Button>
              <form.SubmitButton>
                {editing ? 'Save connection' : 'Add connection'}
              </form.SubmitButton>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
