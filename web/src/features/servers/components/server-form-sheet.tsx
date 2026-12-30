import { useState, type ReactNode } from 'react'

import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { FieldShell } from '@/components/forms/field-shell'
import { FormSheet, FormSheetBody } from '@/components/forms/form-sheet'
import { SegmentedTabs } from '@/components/navigation/segmented-tabs'
import { Button } from '@/components/ui/button'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { SheetBody, SheetFooter } from '@/components/ui/sheet'
import { isApiError } from '@/lib/api/errors'
import type {
  Server,
  ServerConnectionConfiguration,
  ServerPatch,
  ServerMember,
} from '../api'
import {
  useAttachServerMember,
  useCreateServer,
  useServerProviders,
  useUpdateServer,
  useUpdateServerMember,
} from '../queries'
import { ConnectionForm } from './connection-form'

export function ServerFormSheet({
  environmentId,
  server,
  endpoint,
  management,
  onClose,
  onSaved,
}: {
  environmentId: string
  server?: Server
  endpoint?: { member?: ServerMember; revision: string }
  management?: ReactNode
  onClose: () => void
  onSaved?: () => void
}) {
  const discovery = useServerProviders()
  const create = useCreateServer()
  const update = useUpdateServer()
  const updateMember = useUpdateServerMember()
  const attach = useAttachServerMember()
  const [tab, setTab] = useState<'connection' | 'endpoints'>('connection')
  const editing = server !== undefined
  const addingEndpoint = Boolean(endpoint && !endpoint.member)
  const mutation = addingEndpoint
    ? attach
    : endpoint
      ? updateMember
      : editing
        ? update
        : create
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
      if (server && endpoint && !endpoint.member) {
        await attach.mutateAsync({
          environmentId,
          serverId: server.id,
          data: {
            name,
            connection,
            revision: endpoint.revision,
            confirm_storage: true,
          },
        })
      } else if (server) {
        let data: ServerPatch
        if (connection.settings || connection.secrets) {
          data = nameChanged ? { name, connection } : { connection }
        } else if (nameChanged && name) {
          data = { name }
        } else {
          close()
          return
        }
        if (endpoint?.member) {
          await updateMember.mutateAsync({
            environmentId,
            serverId: server.id,
            endpointId: endpoint.member.id,
            data: { ...data, revision: endpoint.revision },
          })
        } else {
          await update.mutateAsync({ environmentId, serverId: server.id, data })
        }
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
      title={
        addingEndpoint
          ? 'Add endpoint'
          : endpoint
            ? 'Configure endpoint'
            : editing
              ? 'Configure connection'
              : 'Add connection'
      }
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
      {management ? (
        <div className="flex px-5 pt-4">
          <SegmentedTabs
            id="connection-configuration"
            ariaLabel="Configure server"
            options={[
              { id: 'connection', label: 'Connection' },
              { id: 'endpoints', label: 'Endpoints' },
            ]}
            value={tab}
            onChange={setTab}
          />
        </div>
      ) : null}
      <div
        role={management ? 'tabpanel' : undefined}
        id={management ? 'connection-configuration-panel' : undefined}
        aria-labelledby={
          management ? `connection-configuration-${tab}-tab` : undefined
        }
        className="flex min-h-0 flex-1 flex-col"
      >
        {tab === 'endpoints' ? <SheetBody>{management}</SheetBody> : null}
        {provider ? (
          <ConnectionForm
            key={provider.id}
            visible={tab === 'connection'}
            provider={
              server?.endpoints?.length && !endpoint
                ? { ...provider, fields: [] }
                : provider
            }
            server={endpoint ? endpoint.member : server}
            attachTo={addingEndpoint ? server?.name : undefined}
            picker={picker}
            fieldErrors={apiError?.fieldErrors}
            pending={mutation.isPending}
            onClose={close}
            onSave={save}
          />
        ) : tab === 'connection' ? (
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
        ) : null}
      </div>
    </FormSheet>
  )
}
