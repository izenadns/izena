import { useCallback, useLayoutEffect, useRef, useState } from 'react'

import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { useToast } from '@/components/feedback/use-toast'
import { useUpdateDNSSEC } from '@/features/dnssec/queries'
import type { Server } from '@/features/servers/api'
import { dnsMutationError, dnsNotDispatched } from '../mutation-error'
import type { DNSAction } from '@/lib/api/openapi.gen'
import { zoneActionConfirmLabels } from '../zone-actions'
import type { RecordRow, Zone } from '../api'
import type { DnsSearch } from '../search'
import { isManagedRRType } from '../record-types'
import { CentralZoneFormSheet } from '../components/central-zone-form-sheet'
import { RRsetEditorSheet } from '../components/rrset-editor-sheet'
import { useDnsFormSubmission } from './use-dns-form-submission'
import {
  useDeleteRecord,
  useDeleteRRset,
  useDeleteZone,
  useZoneAction,
  useZone,
  zoneReadUnavailable,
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
  servers: ReadonlyMap<string, Server>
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

/** Open workflows retain their original resource and drafts across history
 * navigation, including while the newly selected resource is loading. */
export function useDnsWorkbenchOperations(
  view: View,
  change: (server: Server) => 'scope' | 'inventory' | undefined,
) {
  const notify = useToast()
  const latestView = useRef({ ...view, change })
  useLayoutEffect(() => {
    latestView.current = { ...view, change }
  }, [view, change])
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
  const [confirmation, setConfirmation] = useState<
    | { target: Confirmation; origin: string; location: string }
    | { submitted: Confirmation['kind'] }
    | null
  >(null)
  const changed = editor && change(editor.target.server)
  if (changed === 'scope') setEditor(null)
  const dnssecMutation = useUpdateDNSSEC()
  const actionMutation = useZoneAction()
  const deleteZoneMutation = useDeleteZone()
  const deleteRRsetMutation = useDeleteRRset()
  const deleteRecordMutation = useDeleteRecord()
  const target =
    confirmation && 'target' in confirmation ? confirmation.target : undefined
  const kind =
    confirmation && 'submitted' in confirmation
      ? confirmation.submitted
      : target?.kind
  const resource = kind === 'zone-delete' ? 'zone list' : 'zone'
  const submit = useDnsFormSubmission(resource)
  const mutation =
    kind === 'dnssec'
      ? dnssecMutation
      : kind === 'action'
        ? actionMutation
        : kind === 'rrset-delete'
          ? deleteRRsetMutation
          : kind === 'record-delete'
            ? deleteRecordMutation
            : deleteZoneMutation
  const pending = mutation.isPending
  const stale = target && change(target.server)
  // An unsubmitted confirmation expires. Keep observing a submitted mutation
  // even when we must discard its original target and provider detail.
  if (target && stale) {
    if (mutation.isIdle) setConfirmation(null)
    else if (stale === 'scope') setConfirmation({ submitted: target.kind })
  }
  const current = stale ? undefined : target
  // Keep the original target active across browser navigation. A refetch
  // updates access and conflict details, never the draft's edit condition.
  const observed = current ?? editor?.target
  const boundZone = useZone(
    observed?.environmentId ?? '',
    observed?.server.id ?? '',
    observed?.zone.id ?? '',
    observed && (view.servers.get(observed.server.id) ?? observed.server),
  )
  if (
    editor &&
    observed === editor.target &&
    zoneReadUnavailable(boundZone.error)
  )
    setEditor(null)
  const capabilities = boundZone.data?.capabilities
  const canConfirm =
    Boolean(current) &&
    (!mutation.isError || dnsNotDispatched(mutation.error)) &&
    boundZone.isSuccess &&
    boundZone.data.role !== 'viewer' &&
    (target?.kind !== 'zone-delete' || capabilities?.delete_zone === true) &&
    (target?.kind !== 'rrset-delete' ||
      (Boolean(target.rrset.resource_version) &&
        capabilities?.write_rrsets === true &&
        !isManagedRRType(
          target.rrset.type,
          capabilities.managed_record_types,
        ))) &&
    (target?.kind !== 'record-delete' ||
      (Boolean(target.record.resource_version) &&
        capabilities?.write_records === true &&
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

  const closeConfirmation = () => {
    if (pending) return
    mutation.reset()
    setConfirmation(null)
  }
  const confirm = async () => {
    if (!confirmation || !('target' in confirmation) || pending || !canConfirm)
      return
    const { target, origin, location } = confirmation
    const identity = {
      environmentId: target.environmentId,
      serverId: target.server.id,
      zoneId: target.zone.id,
    }
    const request = async () => {
      switch (target.kind) {
        case 'dnssec':
          return dnssecMutation.mutateAsync({
            ...identity,
            data: { enabled: target.enabled },
          })
        case 'action':
          return actionMutation.mutateAsync({
            ...identity,
            action: target.action,
          })
        case 'rrset-delete':
          return deleteRRsetMutation.mutateAsync({
            ...identity,
            headers: {
              'Izena-Expected-Version': target.rrset.resource_version!,
            },
            params: { name: target.rrset.name, type: target.rrset.type },
          })
        case 'record-delete':
          return deleteRecordMutation.mutateAsync({
            ...identity,
            headers: {
              'Izena-Expected-Version': target.record.resource_version!,
            },
            recordId: target.recordId,
          })
        case 'zone-delete':
          return deleteZoneMutation.mutateAsync(identity)
      }
    }
    await submit(request, () => {
      if (
        target.kind === 'zone-delete' &&
        latestView.current.change(target.server) !== 'scope' &&
        viewKey(latestView.current) === origin &&
        browserLocation() === location
      )
        latestView.current.onSelectionChange(target.server.id, '')
      setConfirmation(null)
      notify({ title: 'DNS request completed' })
    })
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
            inventoryChanged={changed === 'inventory'}
            environmentId={editor.target.environmentId}
            server={
              view.servers.get(editor.target.server.id) ?? editor.target.server
            }
            zone={editor.target.zone}
            liveZone={boundZone.isSuccess ? boundZone.data : undefined}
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
            initialServerId={creation.servers[0]!.id}
            servers={creation.servers.filter(
              (server) => change(server) !== 'scope',
            )}
            onClose={() => setCreation(null)}
            onCreated={(serverId, zone) => {
              const server = creation.servers.find((s) => s.id === serverId)
              if (!server || latestView.current.change(server) === 'scope')
                return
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
          open={Boolean(confirmation)}
          onOpenChange={(open) => {
            if (!open) closeConfirmation()
          }}
          title={target ? title : 'DNS request'}
          content={target ? content : 'Access to the original target changed.'}
          confirmLabel={target ? label : 'Submitted'}
          pendingLabel={
            kind === 'action'
              ? 'Requesting…'
              : kind === 'dnssec'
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
          error={
            mutation.isError
              ? dnsMutationError(mutation.error, resource, !target)
              : undefined
          }
          onConfirm={confirm}
        />
      </>
    ),
  }
}

export type DnsWorkbenchOperations = ReturnType<
  typeof useDnsWorkbenchOperations
>
