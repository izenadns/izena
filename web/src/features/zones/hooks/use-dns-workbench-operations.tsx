import { useCallback, useLayoutEffect, useRef, useState } from 'react'

import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { useUpdateDNSSEC } from '@/features/dnssec/queries'
import type { Server } from '@/features/servers/api'
import { isApiError } from '@/lib/api/errors'
import type { RRset, Zone } from '../api'
import type { DnsSearch } from '../search'
import { CentralZoneFormSheet } from '../components/central-zone-form-sheet'
import { RRsetEditorSheet } from '../components/rrset-editor-sheet'
import {
  useDeleteRRset,
  useDeleteZone,
  useNotifyZone,
  useZone,
} from '../queries'

type ZoneTarget = { environmentId: string; server: Server; zone: Zone }
type Editor = RRset | 'new' | 'soa-new'
type Confirmation = ZoneTarget &
  (
    | { kind: 'rrset-delete'; rrset: RRset }
    | { kind: 'zone-delete' }
    | { kind: 'notify' }
    | { kind: 'dnssec'; enabled: boolean }
  )
type View = {
  environmentId: string
  search: DnsSearch
  onSelectionChange: (serverId: string, zoneId: string) => void
}

function browserLocation() {
  return window.location.href
}

function viewKey(view: View) {
  return JSON.stringify([
    view.environmentId,
    view.search.server,
    view.search.server && view.search.zone ? view.search.zone : undefined,
  ])
}

function mutationError(error: unknown) {
  if (!error) return undefined
  const guidance =
    'Read the current zone before retrying; the upstream outcome may be unknown.'
  if (!isApiError(error)) return `The request failed. ${guidance}`
  return error.kind === 'transient'
    ? `${error.message} ${guidance}`
    : error.message
}

/** Open workflows retain their original resource and drafts across history
 * navigation, including while the newly selected resource is loading. */
export function useDnsWorkbenchOperations(view: View) {
  const latestView = useRef(view)
  useLayoutEffect(() => {
    latestView.current = view
  }, [view])
  const [editor, setEditor] = useState<{
    target: ZoneTarget
    value: Editor
  } | null>(null)
  const [creation, setCreation] = useState<{
    environmentId: string
    servers: Server[]
    origin: string
    location: string
  } | null>(null)
  const [confirmation, setConfirmation] = useState<{
    target: Confirmation
    origin: string
    location: string
  } | null>(null)
  const dnssecMutation = useUpdateDNSSEC()
  const actionMutation = useNotifyZone()
  const deleteZoneMutation = useDeleteZone()
  const deleteRRsetMutation = useDeleteRRset()
  const target = confirmation?.target
  const boundZone = useZone(
    target?.environmentId ?? '',
    target?.server.id ?? '',
    target?.zone.id ?? '',
  )
  const mutation =
    target?.kind === 'dnssec'
      ? dnssecMutation
      : target?.kind === 'notify'
        ? actionMutation
        : target?.kind === 'rrset-delete'
          ? deleteRRsetMutation
          : deleteZoneMutation
  const pending = mutation.isPending
  const closeConfirmation = () => {
    if (pending) return
    mutation.reset()
    setConfirmation(null)
  }
  const confirm = async () => {
    if (!confirmation || pending || !boundZone.isSuccess) return
    const { target, origin, location } = confirmation
    const identity = {
      environmentId: target.environmentId,
      serverId: target.server.id,
      zoneId: target.zone.id,
    }
    switch (target.kind) {
      case 'dnssec':
        await dnssecMutation.mutateAsync({
          environmentId: identity.environmentId,
          serverId: identity.serverId,
          zoneId: identity.zoneId,
          data: { enabled: target.enabled },
        })
        break
      case 'notify':
        await actionMutation.mutateAsync(identity)
        break
      case 'rrset-delete':
        await deleteRRsetMutation.mutateAsync({
          environmentId: identity.environmentId,
          serverId: identity.serverId,
          zoneId: identity.zoneId,
          params: { name: target.rrset.name, type: target.rrset.type },
        })
        break
      case 'zone-delete':
        await deleteZoneMutation.mutateAsync(identity)
        if (
          viewKey(latestView.current) === origin &&
          browserLocation() === location
        )
          latestView.current.onSelectionChange(target.server.id, '')
        break
    }
    setConfirmation(null)
  }
  const title =
    target?.kind === 'zone-delete'
      ? `Delete ${target.zone.name}?`
      : target?.kind === 'notify'
        ? 'Send NOTIFY?'
        : target?.kind === 'dnssec'
          ? `${target.enabled ? 'Secure' : 'Unsign'} ${target.zone.name}?`
          : 'Delete RRset?'
  const content =
    target?.kind === 'zone-delete'
      ? `This deletes ${target.zone.name} and all its RRsets from ${target.server.name}. There is no local rollback.`
      : target?.kind === 'notify'
        ? `Ask ${target.server.name} to notify secondaries for ${target.zone.name} at serial ${target.zone.serial ?? 'the current serial'}.`
        : target?.kind === 'dnssec'
          ? `${target.enabled ? 'Enable' : 'Disable'} DNSSEC signing for ${target.zone.name} on ${target.server.name}?`
          : target?.kind === 'rrset-delete'
            ? `This removes ${target.rrset.name} ${target.rrset.type} and every value from ${target.zone.name} on ${target.server.name} immediately.`
            : ''
  const label =
    target?.kind === 'zone-delete'
      ? 'Delete zone'
      : target?.kind === 'notify'
        ? 'Send NOTIFY'
        : target?.kind === 'dnssec'
          ? target.enabled
            ? 'Secure zone'
            : 'Unsign zone'
          : 'Delete RRset'

  const edit = useCallback(
    (target: ZoneTarget, value: Editor) => setEditor({ target, value }),
    [],
  )
  const { reset: resetDNSSEC } = dnssecMutation
  const { reset: resetAction } = actionMutation
  const { reset: resetDeleteZone } = deleteZoneMutation
  const { reset: resetDeleteRRset } = deleteRRsetMutation
  const openConfirmation = useCallback(
    (target: Confirmation) => {
      resetDNSSEC()
      resetAction()
      resetDeleteZone()
      resetDeleteRRset()
      setConfirmation({
        target,
        origin: viewKey(latestView.current),
        location: browserLocation(),
      })
    },
    [resetDNSSEC, resetAction, resetDeleteZone, resetDeleteRRset],
  )
  return {
    dnssecMutation,
    actionMutation,
    deleteRRsetMutation,
    edit,
    openNewZone: (environmentId: string, servers: Server[]) =>
      setCreation({
        environmentId,
        servers,
        origin: viewKey(latestView.current),
        location: browserLocation(),
      }),
    confirm: openConfirmation,
    overlays: (
      <>
        {editor ? (
          <RRsetEditorSheet
            environmentId={editor.target.environmentId}
            serverId={editor.target.server.id}
            zoneId={editor.target.zone.id}
            zoneName={editor.target.zone.name}
            serverName={editor.target.server.name}
            {...(typeof editor.value === 'object'
              ? { rrset: editor.value }
              : {})}
            {...(editor.value === 'soa-new'
              ? { fixedType: 'SOA', fixedName: editor.target.zone.name }
              : {})}
            onClose={() => setEditor(null)}
          />
        ) : null}
        {creation ? (
          <CentralZoneFormSheet
            environmentId={creation.environmentId}
            servers={creation.servers}
            onClose={() => setCreation(null)}
            onCreated={(serverId, zone) => {
              if (
                viewKey(latestView.current) === creation.origin &&
                browserLocation() === creation.location
              )
                latestView.current.onSelectionChange(serverId, zone.id)
              setCreation(null)
            }}
          />
        ) : null}
        <ConfirmDialog
          open={Boolean(target)}
          onOpenChange={(open) => {
            if (!open) closeConfirmation()
          }}
          title={title}
          content={content}
          confirmLabel={label}
          pendingLabel={
            target?.kind === 'notify'
              ? 'Sending…'
              : target?.kind === 'dnssec'
                ? 'Updating…'
                : 'Deleting…'
          }
          variant={
            target?.kind === 'notify' ||
            (target?.kind === 'dnssec' && target.enabled)
              ? 'default'
              : 'destructive'
          }
          pending={pending}
          confirmDisabled={!boundZone.isSuccess}
          error={mutationError(mutation.error)}
          onConfirm={confirm}
        />
      </>
    ),
  }
}

export type DnsWorkbenchOperations = ReturnType<
  typeof useDnsWorkbenchOperations
>
