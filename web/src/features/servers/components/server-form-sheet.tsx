import { useState } from 'react'

import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { FieldShell } from '@/components/forms/field-shell'
import { FormSheet, FormSheetBody } from '@/components/forms/form-sheet'
import { Button } from '@/components/ui/button'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { SheetFooter } from '@/components/ui/sheet'
import { isApiError } from '@/lib/api/errors'
import type { Server, ServerConnectionConfiguration, ServerPatch } from '../api'
import {
  useCreateServer,
  useServerProviders,
  useUpdateServer,
} from '../queries'
import { ConnectionForm } from './connection-form'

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
  const discovery = useServerProviders()
  const create = useCreateServer()
  const update = useUpdateServer()
  const editing = server !== undefined
  const mutation = editing ? update : create
  const apiError = isApiError(mutation.error) ? mutation.error : undefined
  const [selectedProvider, setSelectedProvider] = useState('')
  const providers = discovery.data ?? []
  const providerId = server?.provider ?? selectedProvider
  const provider = providers.find(({ id }) => id === providerId)
  const unavailable = !provider && discovery.isError

  const close = () => {
    if (mutation.isPending) return
    mutation.reset()
    onClose()
  }

  const save = async (
    name: string,
    nameChanged: boolean,
    connection: ServerConnectionConfiguration,
  ) => {
    try {
      if (server) {
        const data: ServerPatch = {}
        if (nameChanged) data.name = name
        if (connection.settings || connection.secrets)
          data.connection = connection
        if (!data.name && !data.connection) {
          close()
          return
        }
        await update.mutateAsync({ environmentId, serverId: server.id, data })
      } else {
        await create.mutateAsync({ environmentId, data: { name, connection } })
      }
      onSaved?.()
      close()
    } catch {
      // Preserve the editable draft and show the mutation error.
    }
  }

  const picker = (
    <FieldShell fieldId="server-provider" label="Provider">
      <Select
        value={provider?.id ?? ''}
        onValueChange={(id) => {
          mutation.reset()
          setSelectedProvider(id)
        }}
        disabled={editing || mutation.isPending || providers.length === 0}
      >
        <SelectTrigger id="server-provider">
          <SelectValue
            placeholder={
              discovery.isPending ? 'Loading providers…' : 'Select a provider'
            }
          />
        </SelectTrigger>
        <SelectContent>
          {providers.map(({ id, name }) => (
            <SelectItem key={id} value={id}>
              {name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </FieldShell>
  )

  return (
    <FormSheet
      open
      onOpenChange={(open) => {
        if (!open) close()
      }}
      title={editing ? 'Configure connection' : 'Add connection'}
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
      {provider ? (
        <ConnectionForm
          key={provider.id}
          provider={provider}
          server={server}
          picker={picker}
          fieldErrors={apiError?.fieldErrors}
          pending={mutation.isPending}
          onClose={close}
          onSave={save}
        />
      ) : (
        <>
          <FormSheetBody>
            {picker}
            {unavailable ? (
              <div className="space-y-2" role="status">
                <p className="secondary-note">
                  Provider settings are unavailable.
                </p>
                <Button
                  type="button"
                  variant="outline"
                  size="compact"
                  onClick={() => void discovery.refetch()}
                >
                  Retry providers
                </Button>
              </div>
            ) : discovery.isSuccess && (editing || providers.length === 0) ? (
              <p className="secondary-note" role="status">
                {editing
                  ? 'The provider for this connection is unavailable.'
                  : 'No DNS providers are installed.'}
              </p>
            ) : null}
          </FormSheetBody>
          <SheetFooter>
            <Button type="button" variant="secondary" onClick={close}>
              Cancel
            </Button>
          </SheetFooter>
        </>
      )}
    </FormSheet>
  )
}
