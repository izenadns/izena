import { ConnectorSettingInput } from '@/components/forms/connector-setting-input'
import { useStore } from '@tanstack/react-form'
import { FormSelect } from '@/components/forms/form-select'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { dnsMutationError } from '../mutation-error'
import { useDnsFormSubmission } from '../hooks/use-dns-form-submission'
import { DnsChangeNotice } from './dns-change-notice'
import { useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'

import { useAppForm } from '@/components/forms/use-app-form'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { cn } from '@/lib/utils'
import {
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { isApiError } from '@/lib/api/errors'
import { RecordTypeLabel } from './record-type-label'
import type { Server } from '@/features/servers/api'
import type { RecordRow, Zone } from '../api'
import {
  useCreateRecord,
  useReplaceRRset,
  useUpdateRecord,
  zoneQueryOptions,
} from '../queries'
import { commentDraft, commentPayload } from '../rrset-comments'
import { rrsetOwnerDisplay } from '../rrset-owner-display'
import { ownerNameError, ownerNameForZone } from '../rrset-owner-name'
import { creatableRecordTypes, schemaFor } from '../record-schemas'
import {
  recordOptions,
  requiresAutomaticTTL,
  updateRecordOption,
  recordContent,
  recordDraft,
  recordDraftError,
  recordPayload,
  rawRecordDraft,
  validateRecordDraft,
  validateRecordDrafts,
  type RecordDraft,
} from '../rrset-draft'
import {
  isManagedRRType,
  recordCategoryLabels,
  rrCategory,
  rrTypeIdentity,
  rrTypeDescription,
} from '../record-types'

function allowsRecordType(
  capabilities: Zone['capabilities'],
  type: string,
  individual: boolean,
) {
  if (individual ? !capabilities?.write_records : !capabilities?.write_rrsets)
    return false
  return creatableRecordTypes(capabilities).includes(type)
}

export function RRsetEditorSheet({
  inventoryChanged,
  environmentId,
  server,
  zoneId,
  zoneName,
  rrset,
  individual = false,
  fixedType,
  fixedName,
  capabilities,
  onClose,
}: {
  environmentId: string
  server: Server
  zoneId: string
  zoneName: string
  inventoryChanged?: boolean
  rrset?: RecordRow
  individual?: boolean
  fixedType?: string
  fixedName?: string
  capabilities: Zone['capabilities']
  onClose: () => void
}) {
  const serverId = server.id
  const queryClient = useQueryClient()
  const submit = useDnsFormSubmission()
  const replace = useReplaceRRset()
  const createRecord = useCreateRecord()
  const updateRecord = useUpdateRecord()
  const editing = Boolean(rrset)
  const recordId = rrset?.recordId
  const mutation = individual
    ? recordId
      ? updateRecord
      : createRecord
    : replace
  const noun = individual ? 'record' : 'RRset'
  const ttlPolicy = capabilities?.ttl
  const automaticTTL = ttlPolicy?.automatic === true
  const normalizedFixedType = fixedType?.trim().toUpperCase()
  const creatingSOA = normalizedFixedType === 'SOA' && !editing
  const editingSOA = editing && rrset?.type.trim().toUpperCase() === 'SOA'
  const lockedType = editing || Boolean(fixedType)
  const lockedName = editing || Boolean(fixedName)
  const apiError = isApiError(mutation.error) ? mutation.error : undefined
  const recordTypes = creatableRecordTypes(capabilities)
  const [defaults] = useState(() => {
    const type =
      rrset?.type?.toUpperCase() ?? normalizedFixedType ?? recordTypes[0] ?? ''
    const ownerDisplay = rrset
      ? rrsetOwnerDisplay(rrset.name, zoneName).name
      : undefined
    return {
      name: ownerDisplay === '@' ? '@' : (rrset?.name ?? fixedName ?? ''),
      type,
      ttl: rrset?.automatic_ttl ? 'Auto' : String(rrset?.ttl ?? 3600),
      records: rrset?.records.map((record) =>
        recordDraft(type, record.content, record.options),
      ) ?? [recordDraft(type)],
      comments: rrset?.comments.map(commentDraft) ?? [],
    }
  })
  const formElement = useRef<HTMLFormElement>(null)
  const form = useAppForm({
    defaultValues: defaults,
    validators: {
      onSubmit: ({ value }) =>
        validateRRsetDraft(
          value,
          zoneName,
          editingSOA || creatingSOA,
          capabilities?.managed_record_types,
          individual,
          capabilities,
        ),
      onSubmitAsync: async ({ value }) => {
        if (editing) return undefined
        try {
          const zone = await queryClient.fetchQuery({
            ...zoneQueryOptions(environmentId, serverId, zoneId, server),
            staleTime: 0,
          })
          if (
            creatingSOA
              ? !zone.capabilities?.edit_soa
              : !allowsRecordType(zone.capabilities, value.type, individual)
          )
            return 'The current zone does not offer this record type.'
          const name = ownerNameForZone(value.name, zoneName).toLowerCase()
          const type = rrTypeIdentity(value.type)
          if (
            !creatingSOA &&
            isManagedRRType(type, zone.capabilities?.managed_record_types)
          )
            return 'This record type is managed by the DNS provider.'
          if (
            !individual &&
            zone.rrsets.some(
              (existing) =>
                ownerNameForZone(existing.name, zone.name).toLowerCase() ===
                  name && rrTypeIdentity(existing.type) === type,
            )
          )
            return 'This RRset already exists. Edit it instead.'
        } catch (error) {
          return isApiError(error)
            ? error.message
            : 'The zone could not be checked. Try again.'
        }
        return undefined
      },
    },
    onSubmitInvalid: () => {
      requestAnimationFrame(() =>
        formElement.current
          ?.querySelector<HTMLElement>('[aria-invalid="true"]')
          ?.focus(),
      )
    },
    onSubmit: async ({ value }) => {
      const type = value.type.trim().toUpperCase()
      const records = recordPayload(type, value.records, capabilities)
      if (individual && records.length !== 1) return
      await submit(async () => {
        const identity = { environmentId, serverId, zoneId }
        const automatic =
          requiresAutomaticTTL(capabilities, type, value.records) ||
          (automaticTTL && value.ttl.toLowerCase() === 'auto')
        const fields = {
          name: ownerNameForZone(value.name, zoneName),
          type,
          ttl: automatic ? 0 : Number(value.ttl),
          comments: commentPayload(value.comments),
          ...(automatic ? { automatic_ttl: true } : {}),
        }
        if (individual) {
          const data = {
            ...fields,
            ...records[0]!,
          }
          if (recordId)
            await updateRecord.mutateAsync({ ...identity, recordId, data })
          else await createRecord.mutateAsync({ ...identity, data })
        } else {
          await replace.mutateAsync({
            ...identity,
            data: { ...fields, records },
          })
        }
      }, onClose)
    },
  })
  const forceAutomaticTTL = useStore(form.store, ({ values }) =>
    requiresAutomaticTTL(capabilities, values.type, values.records),
  )

  const close = () => {
    if (mutation.isPending || form.state.isSubmitting) return
    mutation.reset()
    onClose()
  }

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) close()
      }}
    >
      <DialogContent size="editor">
        <DialogHeader>
          <DialogTitle>
            {creatingSOA
              ? 'Create SOA RRset'
              : editing
                ? `Edit ${noun}`
                : `New ${noun}`}
            {' — '}
            {zoneName}
            {server.name ? ` (${server.name})` : ''}
          </DialogTitle>
        </DialogHeader>
        {inventoryChanged && <DnsChangeNotice />}
        <MutationErrorAlert
          failed={mutation.isError}
          error={undefined}
          title={`${individual ? 'Record' : 'RRset'} request error`}
          fallback={dnsMutationError(mutation.error)}
        />
        <form
          ref={formElement}
          noValidate
          className="flex min-h-0 flex-1 flex-col"
          onSubmit={(event) => {
            event.preventDefault()
            void form.handleSubmit()
          }}
        >
          <form.Subscribe
            selector={(state) =>
              typeof state.errorMap.onSubmit === 'string'
                ? state.errorMap.onSubmit
                : undefined
            }
          >
            {(error) => (
              <MutationErrorAlert
                failed={Boolean(error)}
                error={undefined}
                title={`${individual ? 'Record' : 'RRset'} could not be created`}
                fallback={error ?? ''}
              />
            )}
          </form.Subscribe>
          <form.AppForm>
            <form.FormFields>
              <DialogBody spacing="flush">
                <div className="min-w-0">
                  {creatingSOA ? (
                    <p className="page-body-copy border-border border-b px-5 py-3">
                      Create the zone-apex SOA for {zoneName}. The owner and
                      record type are fixed by the DNS model.
                    </p>
                  ) : null}
                  <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_320px]">
                    <div className="border-border min-w-0 border-b lg:border-r lg:border-b-0">
                      <div className="border-border grid grid-cols-4 gap-x-4 gap-y-4 border-b px-5 py-4">
                        <div className="col-span-4 sm:col-span-2">
                          {creatingSOA ? (
                            <form.Subscribe
                              selector={(state) => state.values.name}
                            >
                              {(name) => (
                                <div className="field-stack">
                                  <span className="label">Owner name</span>
                                  <div className="field-display">
                                    {name || zoneName || 'zone'}
                                    {name && !name.endsWith('.') ? '.' : ''}
                                  </div>
                                  <p className="form-description">
                                    Zone apex is fixed for an SOA RRset.
                                  </p>
                                </div>
                              )}
                            </form.Subscribe>
                          ) : (
                            <form.AppField name="name">
                              {(field) => (
                                <field.TextField
                                  label="Owner name"
                                  autoComplete="off"
                                  disabled={lockedName}
                                  variant="technical"
                                  error={apiError?.fieldErrors.name}
                                />
                              )}
                            </form.AppField>
                          )}
                        </div>
                        <div className="col-span-2 sm:col-span-1">
                          <form.AppField
                            name="type"
                            validators={{
                              onChange: ({ value }) =>
                                !value.trim()
                                  ? 'Choose a record type.'
                                  : undefined,
                            }}
                          >
                            {(field) =>
                              creatingSOA ? (
                                <div className="field-stack">
                                  <span className="label">Record type</span>
                                  <div className="field-display gap-2">
                                    <RecordTypeLabel type="SOA" />
                                  </div>
                                  <p className="form-description">
                                    Fixed for the zone apex.
                                  </p>
                                </div>
                              ) : lockedType ? (
                                <div className="field-stack">
                                  <span className="label">Record type</span>
                                  <div className="field-display gap-2">
                                    <RecordTypeLabel type={field.state.value} />
                                  </div>
                                </div>
                              ) : (
                                <div className="field-stack">
                                  <label className="label" htmlFor="rrset-type">
                                    Record type
                                  </label>
                                  <FormSelect
                                    value={field.state.value}
                                    onValueChange={(value) => {
                                      field.handleChange(value)
                                      form.setFieldValue('records', [
                                        recordDraft(value),
                                      ])
                                    }}
                                  >
                                    <SelectTrigger id="rrset-type">
                                      <span className="flex min-w-0 items-center gap-2">
                                        <RecordTypeLabel
                                          type={field.state.value}
                                          showType={false}
                                        />
                                        <SelectValue />
                                      </span>
                                    </SelectTrigger>
                                    <SelectContent>
                                      {recordTypes.map((type) => (
                                        <SelectItem key={type} value={type}>
                                          <RecordTypeLabel
                                            type={type}
                                            marker={false}
                                          />{' '}
                                          <span className="text-text-faint ml-1">
                                            {
                                              recordCategoryLabels[
                                                rrCategory(type)
                                              ]
                                            }
                                          </span>
                                        </SelectItem>
                                      ))}
                                    </SelectContent>
                                  </FormSelect>
                                  {field.state.meta.errors[0] ? (
                                    <p className="field-error" role="alert">
                                      {field.state.meta.errors[0]}
                                    </p>
                                  ) : null}
                                </div>
                              )
                            }
                          </form.AppField>
                        </div>
                        <div className="col-span-2 sm:col-span-1">
                          {forceAutomaticTTL ? (
                            <label className="text-text-muted grid gap-1 text-[11px]">
                              TTL
                              <Input
                                readOnly
                                value="Auto"
                                variant="technical"
                              />
                            </label>
                          ) : (
                            <form.AppField
                              name="ttl"
                              validators={{
                                onChange: ({ value }) =>
                                  ttlError(value, ttlPolicy),
                              }}
                            >
                              {(field) => (
                                <field.TextField
                                  label="TTL"
                                  type={automaticTTL ? 'text' : 'number'}
                                  variant="technical"
                                  placeholder={
                                    automaticTTL ? 'Auto or seconds' : undefined
                                  }
                                  min={ttlPolicy?.minimum ?? 0}
                                  max={ttlPolicy?.maximum ?? 2147483647}
                                  inputMode={
                                    automaticTTL ? undefined : 'numeric'
                                  }
                                  error={apiError?.fieldErrors.ttl}
                                />
                              )}
                            </form.AppField>
                          )}
                        </div>
                      </div>
                      <form.Subscribe selector={(state) => state.values.type}>
                        {(type) =>
                          schemaNote(type) ? (
                            <div className="border-border bg-warning/10 text-text-muted border-b px-5 py-3 text-[11px] leading-relaxed">
                              <span className="text-warning mr-2 font-semibold uppercase">
                                Provider-specific
                              </span>
                              {schemaNote(type)}
                            </div>
                          ) : null
                        }
                      </form.Subscribe>
                      <form.Subscribe selector={(state) => state.values.type}>
                        {(type) => (
                          <form.AppField name="records">
                            {(field) => (
                              <RecordRows
                                type={type}
                                single={individual}
                                capabilities={capabilities}
                                value={field.state.value}
                                error={field.state.meta.errors[0]}
                                onChange={field.handleChange}
                                onBlur={field.handleBlur}
                              />
                            )}
                          </form.AppField>
                        )}
                      </form.Subscribe>
                      {!editingSOA &&
                      !creatingSOA &&
                      capabilities?.record_comments ? (
                        <form.AppField name="comments" mode="array">
                          {(array) => (
                            <fieldset>
                              <legend className="sr-only">Comments</legend>
                              <div className="border-border flex items-center justify-between border-b px-5 py-2">
                                <span className="label">Comments</span>
                                {array.state.value.length <
                                (capabilities.max_record_comments ?? 10_000) ? (
                                  <Button
                                    type="button"
                                    size="compact"
                                    variant="outline"
                                    onClick={() =>
                                      array.pushValue(commentDraft())
                                    }
                                  >
                                    + comment
                                  </Button>
                                ) : null}
                              </div>
                              {array.state.value.map((comment, index) => (
                                <form.AppField
                                  key={comment.key}
                                  name={`comments[${index}].content`}
                                >
                                  {(field) => (
                                    <div className="border-border grid gap-2 border-b px-5 py-4">
                                      <div className="flex items-center justify-between">
                                        <label
                                          className="label"
                                          htmlFor={`rrset-comment-${comment.key}`}
                                        >
                                          Comment {index + 1}
                                        </label>
                                        <Button
                                          type="button"
                                          size="compact"
                                          variant="outline"
                                          aria-label={`Remove comment ${index + 1}`}
                                          onClick={() =>
                                            array.removeValue(index)
                                          }
                                        >
                                          Remove
                                        </Button>
                                      </div>
                                      <Textarea
                                        id={`rrset-comment-${comment.key}`}
                                        value={field.state.value}
                                        onBlur={field.handleBlur}
                                        onChange={(event) =>
                                          field.handleChange(event.target.value)
                                        }
                                        variant="large"
                                      />
                                    </div>
                                  )}
                                </form.AppField>
                              ))}
                            </fieldset>
                          )}
                        </form.AppField>
                      ) : null}
                    </div>
                    <form.Subscribe
                      selector={(state) => ({
                        name: state.values.name,
                        type: state.values.type,
                        ttl: state.values.ttl,
                        records: state.values.records,
                      })}
                    >
                      {(values) => (
                        <RRsetPreview
                          zoneName={zoneName}
                          name={values.name}
                          type={values.type}
                          ttl={forceAutomaticTTL ? 'Auto' : values.ttl}
                          records={values.records}
                        />
                      )}
                    </form.Subscribe>
                  </div>
                </div>
              </DialogBody>
              <DialogFooter>
                <form.Subscribe selector={(state) => state.isSubmitting}>
                  {(pending) => (
                    <>
                      <Button
                        type="button"
                        variant="secondary"
                        onClick={close}
                        disabled={pending || mutation.isPending}
                      >
                        Cancel
                      </Button>
                      <Button
                        type="submit"
                        disabled={pending || mutation.isPending}
                      >
                        {pending
                          ? 'Saving…'
                          : creatingSOA
                            ? 'Create SOA RRset'
                            : editing
                              ? individual
                                ? 'Save record'
                                : 'Replace RRset'
                              : `Create ${noun}`}
                      </Button>
                    </>
                  )}
                </form.Subscribe>
              </DialogFooter>
            </form.FormFields>
          </form.AppForm>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function RecordRows({
  type,
  single,
  capabilities,
  value,
  error: fieldError,
  onChange,
  onBlur,
}: {
  type: string
  single: boolean
  capabilities: Zone['capabilities']
  value: RecordDraft[]
  error: string | undefined
  onChange: (value: RecordDraft[]) => void
  onBlur: () => void
}) {
  const schema = schemaFor(type)
  const arrayError = Boolean(
    fieldError && value.every((record) => !recordDraftError(type, record)),
  )
  return (
    <fieldset
      aria-invalid={arrayError}
      aria-describedby={arrayError ? 'rrset-records-error' : undefined}
      tabIndex={arrayError ? -1 : undefined}
    >
      <legend className="sr-only">
        {single ? 'Record value' : 'Records in this RRset'}
      </legend>
      <div className="border-border bg-surface flex items-center justify-between border-b px-5 py-2">
        <span className="label">
          {single ? 'Record value' : `Records in this RRset — ${value.length}`}
        </span>
        {!single && !schema.single ? (
          <Button
            type="button"
            size="compact"
            variant="outline"
            onClick={() => onChange([...value, recordDraft(type)])}
          >
            + value
          </Button>
        ) : null}
      </div>
      {value.map((record, index) => {
        const parsed = record.values
        const recordSchema = record.mode === 'raw' ? schemaFor('') : schema
        const canSwitchMode =
          type.toUpperCase() !== 'SOA' &&
          (schema.fields.length > 1 ||
            schema.fields.some((field) => field.quoted || field.rest))
        const prettyDraft =
          record.mode === 'raw'
            ? recordDraft(type, parsed.content ?? '', record.options)
            : undefined
        const rowError = fieldError ? recordDraftError(type, record) : undefined
        return (
          <div key={record.key} className="border-border border-b">
            <div className="border-border flex items-center justify-between border-b px-5 py-1.5">
              <span className="flex items-center gap-1.5">
                <RecordTypeLabel type={type || 'record'} />
                <span className="text-text-muted font-mono text-[11px] font-semibold">
                  #{index + 1}
                </span>
              </span>
              <div className="flex items-center gap-3">
                {canSwitchMode ? (
                  record.mode === 'structured' ? (
                    <Button
                      type="button"
                      size="compact"
                      variant="outline"
                      onClick={() => {
                        const records = value.slice()
                        records[index] = rawRecordDraft(type, record)
                        onChange(records)
                      }}
                    >
                      Edit raw
                    </Button>
                  ) : (
                    <Button
                      type="button"
                      size="compact"
                      variant="outline"
                      disabled={prettyDraft?.mode !== 'structured'}
                      onClick={() => {
                        if (!prettyDraft || prettyDraft.mode !== 'structured')
                          return
                        const records = value.slice()
                        records[index] = {
                          ...prettyDraft,
                          key: record.key,
                          creating: record.creating,
                        }
                        onChange(records)
                      }}
                    >
                      Edit fields
                    </Button>
                  )
                ) : null}
                {recordOptions(capabilities, type, record).map(
                  ({ field, value: option }) => (
                    <ConnectorSettingInput
                      key={field.key}
                      field={field}
                      value={option}
                      onBlur={onBlur}
                      onChange={(nextValue) => {
                        const next = value.slice()
                        next[index] = updateRecordOption(
                          record,
                          field.key,
                          nextValue,
                        )
                        onChange(next)
                      }}
                    />
                  ),
                )}
                {value.length > 1 ? (
                  <button
                    type="button"
                    className="text-text-faint hover:text-error text-[11px]"
                    onClick={() =>
                      onChange(
                        value.filter((_, candidate) => candidate !== index),
                      )
                    }
                  >
                    remove
                  </button>
                ) : null}
              </div>
            </div>
            <div className="grid grid-cols-4 gap-x-4 gap-y-4 px-5 py-4">
              {recordSchema.fields
                .filter((field) => !field.hidden)
                .map((field) => {
                  const invalid = rowError?.key === field.key
                  const fieldValue = parsed[field.key] ?? ''
                  const fieldId = `rr-${record.key}-${field.key}`
                  const update = (next: string) => {
                    const nextRecords = value.slice()
                    nextRecords[index] = {
                      ...record,
                      values: { ...parsed, [field.key]: next },
                    }
                    onChange(nextRecords)
                  }
                  return (
                    <div
                      key={field.key}
                      className={
                        recordSchema.fields.length === 1
                          ? 'col-span-4 grid gap-1.5'
                          : 'col-span-4 grid gap-1.5 sm:col-span-2'
                      }
                    >
                      <label className="label" htmlFor={fieldId}>
                        {field.label}
                      </label>
                      {field.kind === 'select' ? (
                        <FormSelect value={fieldValue} onValueChange={update}>
                          <SelectTrigger
                            id={fieldId}
                            onBlur={onBlur}
                            aria-invalid={invalid}
                            aria-describedby={
                              invalid ? 'rrset-records-error' : undefined
                            }
                          >
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {field.options?.map((option) => (
                              <SelectItem key={option} value={option}>
                                {option}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </FormSelect>
                      ) : record.mode === 'raw' ? (
                        <>
                          <Textarea
                            id={fieldId}
                            value={fieldValue}
                            onChange={(event) => update(event.target.value)}
                            onBlur={onBlur}
                            aria-invalid={invalid}
                            aria-describedby={[
                              `${fieldId}-description`,
                              invalid ? 'rrset-records-error' : undefined,
                            ]
                              .filter(Boolean)
                              .join(' ')}
                            variant="technical"
                            spellCheck={false}
                          />
                          <p
                            id={`${fieldId}-description`}
                            className="form-description"
                          >
                            This record uses raw presentation format to preserve
                            quoted chunks, escapes, and other syntax exactly.
                          </p>
                        </>
                      ) : (
                        <Input
                          id={fieldId}
                          type={field.kind === 'number' ? 'number' : 'text'}
                          inputMode={
                            field.kind === 'number' ? 'numeric' : undefined
                          }
                          value={fieldValue}
                          onChange={(event) => update(event.target.value)}
                          onBlur={onBlur}
                          aria-invalid={invalid}
                          aria-describedby={
                            invalid ? 'rrset-records-error' : undefined
                          }
                          placeholder={field.placeholder}
                          variant="technical"
                        />
                      )}
                    </div>
                  )
                })}
            </div>
          </div>
        )
      })}
      {fieldError ? (
        <p
          id="rrset-records-error"
          className="text-error px-5 py-2 text-[11px]"
          role="alert"
        >
          {fieldError}
        </p>
      ) : null}
    </fieldset>
  )
}

function schemaNote(type: string): string | undefined {
  return schemaFor(type).note
}

function RRsetPreview({
  zoneName,
  name,
  type,
  ttl,
  records,
}: {
  zoneName: string
  name: string
  type: string
  ttl: string
  records: RecordDraft[]
}) {
  const ownerError = ownerNameError(name, zoneName)
  const owner = ownerError ? 'INVALID OWNER' : ownerNameForZone(name, zoneName)
  const displayType = type.trim().toUpperCase() || 'TYPE'
  return (
    <aside className="bg-surface">
      <div className="border-border border-b px-4 py-2.5">
        <span className="label">Record content preview</span>
      </div>
      <div className="inspector-section-heading">
        {records.map((record, index) => {
          const recordError = validateRecordDraft(type, record)
          const content = recordError
            ? 'INCOMPLETE RECORD'
            : recordContent(type, record)
          return (
            <pre
              key={index}
              title={ownerError ?? recordError}
              className={cn(
                'mb-2 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap last:mb-0',
                ownerError || recordError ? 'text-error' : 'text-text-muted',
              )}
            >
              {`${owner} ${ttl || '—'} IN ${displayType} `}
              {content}
            </pre>
          )
        })}
      </div>
      <div className="px-4 py-3">
        <div className="label mb-2">Used for</div>
        <p className="text-text-faint text-[11px] leading-relaxed">
          {rrTypeDescription(type)}
        </p>
      </div>
    </aside>
  )
}

function validateRRsetDraft(
  value: {
    name: string
    type: string
    ttl: string
    records: RecordDraft[]
  },
  zoneName: string,
  soaEditor: boolean,
  managedTypes: readonly string[] | undefined,
  single: boolean,
  capabilities: Zone['capabilities'],
) {
  const type = value.type.trim().toUpperCase()
  const typeError = !type
    ? 'Choose a record type.'
    : isManagedRRType(type, managedTypes) && !(type === 'SOA' && soaEditor)
      ? 'This record type is managed by the DNS provider.'
      : undefined
  const fields = {
    name: ownerNameError(value.name, zoneName),
    type: typeError,
    ttl: requiresAutomaticTTL(capabilities, type, value.records)
      ? undefined
      : ttlError(value.ttl, capabilities?.ttl),
    records:
      single && value.records.length !== 1
        ? 'Enter one record value.'
        : validateRecordDrafts(type, value.records),
  }
  return Object.values(fields).some(Boolean) ? { fields } : undefined
}

function ttlError(
  value: string,
  ttl: NonNullable<Zone['capabilities']>['ttl'],
) {
  if (ttl?.automatic && value.toLowerCase() === 'auto') return undefined
  const minimum = ttl?.minimum ?? 0
  const maximum = ttl?.maximum ?? 2147483647
  if (
    /^\d+$/.test(value) &&
    Number(value) >= minimum &&
    Number(value) <= maximum
  )
    return undefined
  return ttl?.automatic
    ? `Enter Auto or a TTL between ${minimum} and ${maximum} seconds.`
    : `Enter a TTL between ${minimum} and ${maximum} seconds.`
}
