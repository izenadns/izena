import { useCallback, useLayoutEffect, useRef, useState } from 'react'

import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { useUpdateDNSSEC } from '@/features/dnssec/queries'
import type { Server } from '@/features/servers/api'
import { isApiError } from '@/lib/api/errors'
import type { DNSAction } from '@/lib/api/openapi.gen'
import { zoneActionConfirmLabels } from '../zone-actions'
import type { RecordRow, Zone } from '../api'
import type { DnsSearch } from '../search'
import { isManagedRRType } from '../record-types'
import { CentralZoneFormSheet } from '../components/central-zone-form-sheet'
import { RRsetEditorSheet } from '../components/rrset-editor-sheet'
import {
  useDeleteRecord,
  useDeleteRRset,
  useDeleteZone,
  useZoneAction,
  useZone,
} from '../queries'

type ZoneTarget = { environmentId: string; server: Server; zone: Zone }
type Editor = RecordRow | 'new' | 'soa-new'
type Confirmation = ZoneTarget &
  (
    | { kind: 'rrset-delete'; rrset: RecordRow }
    | { kind: 'record-delete'; record: RecordRow; recordId: string }
    | { kind: 'zone-delete' }
    | { kind: 'action'; action: DNSAction }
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
  const actionMutation = useZoneAction()
  const deleteZoneMutation = useDeleteZone()
  const deleteRRsetMutation = useDeleteRRset()
  const deleteRecordMutation = useDeleteRecord()
  const target = confirmation?.target
  const boundZone = useZone(
    target?.environmentId ?? '',
    target?.server.id ?? '',
    target?.zone.id ?? '',
  )
  const capabilities = boundZone.data?.capabilities
  const canConfirm =
    boundZone.isSuccess &&
    (target?.kind !== 'zone-delete' || capabilities?.delete_zone === true) &&
    (target?.kind !== 'rrset-delete' ||
      (capabilities?.write_rrsets === true &&
        !isManagedRRType(
          target.rrset.type,
          capabilities.managed_record_types,
        ))) &&
    (target?.kind !== 'record-delete' ||
      (capabilities?.write_records === true &&
        !isManagedRRType(
          target.record.type,
          capabilities.managed_record_types,
        ))) &&
    (target?.kind !== 'action' ||
      capabilities?.actions.includes(target.action) === true) &&
    (target?.kind !== 'dnssec' ||
      Boolean(
        capabilities?.dnssec.inspect &&
        capabilities.dnssec.signing === 'supported',
      ))

  const mutation =
    target?.kind === 'dnssec'
      ? dnssecMutation
      : target?.kind === 'action'
        ? actionMutation
        : target?.kind === 'rrset-delete'
          ? deleteRRsetMutation
          : target?.kind === 'record-delete'
            ? deleteRecordMutation
            : deleteZoneMutation
  const pending = mutation.isPending
  const closeConfirmation = () => {
    if (pending) return
    mutation.reset()
    setConfirmation(null)
  }
  const confirm = async () => {
    if (!confirmation || pending || !canConfirm) return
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
      case 'action':
        await actionMutation.mutateAsync({ ...identity, action: target.action })
        break
      case 'rrset-delete':
        await deleteRRsetMutation.mutateAsync({
          environmentId: identity.environmentId,
          serverId: identity.serverId,
          zoneId: identity.zoneId,
          params: { name: target.rrset.name, type: target.rrset.type },
        })
        break
      case 'record-delete':
        await deleteRecordMutation.mutateAsync({
          ...identity,
          recordId: target.recordId,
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
      : target?.kind === 'action'
        ? `${zoneActionConfirmLabels[target.action]}?`
        : target?.kind === 'dnssec'
          ? target.enabled
            ? `Secure ${target.zone.name}?`
            : `Disable DNSSEC for ${target.zone.name}?`
          : target?.kind === 'record-delete'
            ? 'Delete DNS record?'
            : 'Delete RRset?'
  const content =
    target?.kind === 'zone-delete'
      ? `This deletes ${target.zone.name} and all its DNS records from ${target.server.name}. There is no local rollback.`
      : target?.kind === 'action'
        ? target.action === 'notify'
          ? `Ask ${target.server.name} to notify secondaries for ${target.zone.name} at serial ${target.zone.serial ?? 'the current serial'}.`
          : target.action === 'rectify'
            ? `Ask ${target.server.name} to rectify ${target.zone.name}.`
            : `Ask ${target.server.name} to retrieve ${target.zone.name} from its transfer primaries.`
        : target?.kind === 'dnssec'
          ? target.enabled
            ? `Enable DNSSEC signing for ${target.zone.name} on ${target.server.name}?`
            : `Disable DNSSEC for ${target.zone.name} on ${target.server.name}? The provider may continue serving existing signatures.`
          : target?.kind === 'rrset-delete'
            ? `This removes ${target.rrset.name} ${target.rrset.type} and every value from ${target.zone.name} on ${target.server.name} immediately.`
            : target?.kind === 'record-delete'
              ? `This removes the ${target.record.name} ${target.record.type} record with value ${target.record.records[0]?.content ?? '—'} from ${target.zone.name} on ${target.server.name} immediately.`
              : ''
  const label =
    target?.kind === 'zone-delete'
      ? 'Delete zone'
      : target?.kind === 'action'
        ? zoneActionConfirmLabels[target.action]
        : target?.kind === 'dnssec'
          ? target.enabled
            ? 'Secure zone'
            : 'Disable DNSSEC'
          : target?.kind === 'record-delete'
            ? 'Delete record'
            : 'Delete RRset'

  const edit = useCallback(
    (target: ZoneTarget, value: Editor) => setEditor({ target, value }),
    [],
  )
  const { reset: resetDNSSEC } = dnssecMutation
  const { reset: resetAction } = actionMutation
  const { reset: resetDeleteZone } = deleteZoneMutation
  const { reset: resetDeleteRRset } = deleteRRsetMutation
  const { reset: resetDeleteRecord } = deleteRecordMutation
  const openConfirmation = useCallback(
    (target: Confirmation) => {
      resetDNSSEC()
      resetAction()
      resetDeleteZone()
      resetDeleteRRset()
      resetDeleteRecord()
      setConfirmation({
        target,
        origin: viewKey(latestView.current),
        location: browserLocation(),
      })
    },
    [
      resetDNSSEC,
      resetAction,
      resetDeleteZone,
      resetDeleteRRset,
      resetDeleteRecord,
    ],
  )
  return {
    dnssecMutation,
    actionMutation,
    deleteRRsetMutation,
    deleteRecordMutation,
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
            capabilities={editor.target.zone.capabilities}
            individual={
              editor.target.zone.capabilities?.record_model === 'records'
            }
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
            target?.kind === 'action'
              ? 'Requesting…'
              : target?.kind === 'dnssec'
                ? 'Updating…'
                : 'Deleting…'
          }
          variant={
            target?.kind === 'action' ||
            (target?.kind === 'dnssec' && target.enabled)
              ? 'default'
              : 'destructive'
          }
          pending={pending}
          confirmDisabled={!canConfirm}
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
