import { useState } from 'react'

import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { StatusMark } from '@/components/feedback/status-mark'
import { useToast } from '@/components/feedback/use-toast'
import { InspectorSection } from '@/components/layout/inspector-section'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { isApiError } from '@/lib/api/errors'
import { useReadDenied } from '@/hooks/use-read-denied'
import type { Server, ServerMember } from '../api'
import {
  useRemoveServerMember,
  useReplaceTransferListeners,
  useSetStorageConfirmation,
  useServerRelationships,
  useTestServer,
} from '../queries'
import { formatProbeDate, serverConnectionStatus } from '../status'
import { ServerFormSheet } from './server-form-sheet'

type RelationshipEditor =
  | { kind: 'add'; revision: string }
  | { kind: 'update' | 'remove'; member: ServerMember; revision: string }
  | { kind: 'listeners'; addresses: string; revision: string }
  | { kind: 'storage'; confirmed: boolean; revision: string }

export function ServerRelationshipsSection({ server }: { server: Server }) {
  const environmentId = server.environment_id
  const view = useServerRelationships(environmentId, server.id)
  const [editor, setEditor] = useState<RelationshipEditor>()
  const test = useTestServer()
  const remove = useRemoveServerMember()
  const save = useReplaceTransferListeners()
  const storage = useSetStorageConfirmation()
  const notify = useToast()
  const close = () => {
    remove.reset()
    storage.reset()
    save.reset()
    setEditor(undefined)
  }
  const inaccessible = useReadDenied(view)
  if (editor && inaccessible) setEditor(undefined)
  if (!view.data || inaccessible) {
    return (
      <InspectorSection title="Endpoints">
        {view.isPending ? (
          <p className="secondary-note-compact" role="status">
            Reading endpoints…
          </p>
        ) : (
          <div className="space-y-2">
            <MutationErrorAlert
              failed
              error={view.error}
              title="Endpoints unavailable"
              fallback="Refresh this server to check access."
            />
            <Button
              variant="outline"
              size="compact"
              onClick={() => void view.refetch()}
            >
              Try again
            </Button>
          </div>
        )}
      </InspectorSection>
    )
  }
  const { revision, members, listeners, storage_confirmed } = view.data
  const canAttach = !members.length || storage_confirmed
  const identity = { environmentId, serverId: server.id }

  return (
    <>
      {view.isError ? (
        <MutationErrorAlert
          failed
          error={view.error}
          title="Showing previous endpoint details"
          fallback="Refresh this server to check for changes."
        />
      ) : null}
      {server.shared_storage || members.length ? (
        <InspectorSection title="Management endpoints">
          <div className="grid gap-3">
            {members.length ? (
              <>
                <p className="secondary-note">
                  {storage_confirmed
                    ? 'All endpoints serve the same writable store. Withdraw confirmation before separating them.'
                    : 'Shared storage needs confirmation. Isolate or remove conflicting endpoints before rechecking.'}
                </p>
                <Button
                  variant="outline"
                  disabled={test.isPending}
                  onClick={() =>
                    setEditor({
                      kind: 'storage',
                      confirmed: !storage_confirmed,
                      revision,
                    })
                  }
                >
                  {storage_confirmed
                    ? 'Withdraw confirmation'
                    : 'Confirm and recheck storage'}
                </Button>
              </>
            ) : (
              <p className="secondary-note">
                Add an endpoint only if it shares the writable store of{' '}
                {server.name}. Izena can use either endpoint for reads and
                writes.
              </p>
            )}
            {members.map((member) => {
              const status = serverConnectionStatus(
                member.last_test_status,
                member.last_test_code,
              )
              const checking =
                test.isPending &&
                test.variables?.params?.endpoint_id === member.id
              return (
                <div
                  key={member.id}
                  className="border-border grid gap-2 border-b pb-3"
                >
                  <strong className="text-[13px] [overflow-wrap:anywhere]">
                    {member.name}
                  </strong>
                  <div>
                    <StatusMark label={status.label} tone={status.variant} />
                  </div>
                  <p className="secondary-note-compact">
                    Last check · {formatProbeDate(member.last_tested_at)}
                  </p>
                  {Object.entries(member.settings).map(([key, value]) => (
                    <p
                      key={key}
                      className="secondary-note-compact [overflow-wrap:anywhere]"
                    >
                      {key.replaceAll('_', ' ')} ·{' '}
                      <span className="font-mono">{value}</span>
                    </p>
                  ))}
                  <div className="flex flex-wrap gap-2">
                    <Button
                      variant="outline"
                      size="compact"
                      disabled={test.isPending}
                      aria-label={`Configure endpoint ${member.name}`}
                      onClick={() =>
                        setEditor({ kind: 'update', member, revision })
                      }
                    >
                      Configure
                    </Button>
                    <Button
                      variant="outline"
                      size="compact"
                      disabled={test.isPending}
                      aria-label={`Test endpoint ${member.name}`}
                      onClick={() =>
                        test.mutate(
                          { ...identity, params: { endpoint_id: member.id } },
                          {
                            onSuccess: (result) =>
                              notify({
                                title:
                                  result.status === 'passed'
                                    ? 'Endpoint passed'
                                    : 'Endpoint failed',
                                description: member.name,
                              }),
                          },
                        )
                      }
                    >
                      {checking ? 'Testing…' : 'Test'}
                    </Button>
                    {members.length > 1 ? (
                      <Button
                        variant="outline-destructive"
                        size="compact"
                        disabled={test.isPending}
                        aria-label={`Remove endpoint ${member.name}`}
                        onClick={() =>
                          setEditor({ kind: 'remove', member, revision })
                        }
                      >
                        Remove
                      </Button>
                    ) : null}
                  </div>
                </div>
              )
            })}
            <MutationErrorAlert
              failed={test.isError}
              error={test.error}
              title="Endpoint test failed"
              fallback="The endpoint did not return a usable response."
            />
            {server.shared_storage && canAttach ? (
              <div className="flex flex-wrap gap-2">
                <Button
                  disabled={test.isPending}
                  onClick={() => setEditor({ kind: 'add', revision })}
                >
                  Add endpoint
                </Button>
              </div>
            ) : null}
          </div>
        </InspectorSection>
      ) : null}
      {server.transfers || listeners.length ? (
        <InspectorSection title="Transfer addresses">
          <div className="grid gap-2">
            <p className="secondary-note">
              Optional addresses where this server supplies zone transfers.
              Izena uses them to group existing copies automatically.
            </p>
            {listeners.map((address) => (
              <p
                key={address}
                className="font-mono text-[12px] [overflow-wrap:anywhere]"
              >
                {address}
              </p>
            ))}
            <Button
              variant="outline"
              disabled={!canAttach && !listeners.length}
              onClick={() =>
                setEditor({
                  kind: 'listeners',
                  revision,
                  addresses: listeners.join(', '),
                })
              }
            >
              {listeners.length
                ? 'Edit transfer addresses'
                : 'Add transfer addresses'}
            </Button>
          </div>
        </InspectorSection>
      ) : null}
      {editor?.kind === 'listeners' ? (
        <ConfirmDialog
          open
          title="Transfer addresses"
          variant="default"
          onOpenChange={(open) => {
            if (!open) close()
          }}
          content={
            <label className="grid gap-2">
              Only list addresses that reach {server.name}’s store from every
              receiver in this environment. Leave empty to remove them. Izena
              never contacts these addresses.
              <Input
                aria-label="Transfer addresses"
                variant="technical"
                autoComplete="off"
                spellCheck={false}
                value={editor.addresses}
                disabled={save.isPending}
                onChange={(event) =>
                  setEditor({ ...editor, addresses: event.target.value })
                }
                placeholder="192.0.2.10:53, [2001:db8::1]:53"
              />
            </label>
          }
          confirmLabel="Save addresses"
          pending={save.isPending}
          error={isApiError(save.error) ? save.error.message : undefined}
          onConfirm={async () => {
            await save.mutateAsync({
              ...identity,
              data: {
                revision: editor.revision,
                listeners: editor.addresses.split(/[\s,]+/).filter(Boolean),
              },
            })
            notify({
              title: 'Transfer addresses updated',
              description: server.name,
            })
            close()
          }}
        />
      ) : null}
      {editor?.kind === 'storage' ? (
        <ConfirmDialog
          open
          title={
            editor.confirmed
              ? 'Confirm shared storage?'
              : 'Withdraw confirmation?'
          }
          onOpenChange={(open) => {
            if (!open) close()
          }}
          variant={editor.confirmed ? 'default' : 'destructive'}
          content={
            editor.confirmed
              ? 'Confirm all endpoints use one writable store, see writes immediately and cannot write to independent copies. Izena will recheck the endpoints.'
              : 'This suspends access through these endpoints until an owner confirms the shared store again.'
          }
          confirmLabel={
            editor.confirmed ? 'Confirm and recheck' : 'Withdraw confirmation'
          }
          pending={storage.isPending}
          error={isApiError(storage.error) ? storage.error.message : undefined}
          onConfirm={async () => {
            await storage.mutateAsync({
              ...identity,
              data: { revision: editor.revision, confirmed: editor.confirmed },
            })
            notify({
              title: editor.confirmed
                ? 'Shared storage confirmed'
                : 'Confirmation withdrawn',
              description: server.name,
            })
            close()
          }}
        />
      ) : null}
      {editor?.kind === 'update' || editor?.kind === 'add' ? (
        <ServerFormSheet
          environmentId={environmentId}
          server={server}
          endpoint={editor}
          onSaved={() =>
            notify({
              title:
                editor.kind === 'add' ? 'Endpoint added' : 'Endpoint updated',
            })
          }
          onClose={close}
        />
      ) : null}
      {editor?.kind === 'remove' ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => {
            if (!open) close()
          }}
          title="Remove endpoint?"
          content={`Remove ${editor.member.name} and its credentials from Izena. ${server.name} keeps its other endpoints, permissions and transfer addresses. DNS data stays at the provider.`}
          confirmLabel="Remove endpoint"
          pendingLabel="Removing…"
          pending={remove.isPending}
          error={isApiError(remove.error) ? remove.error.message : undefined}
          onConfirm={async () => {
            await remove.mutateAsync({
              ...identity,
              endpointId: editor.member.id,
              params: { revision: editor.revision },
            })
            notify({ title: 'Endpoint removed' })
            close()
          }}
        />
      ) : null}
    </>
  )
}
