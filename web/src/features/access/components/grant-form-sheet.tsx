import { directorySearchError } from '@/lib/routing/table-search'
import { type ReactNode, useEffect, useRef, useState } from 'react'
import { useStore } from '@tanstack/react-form'

import {
  FormSheet,
  FormSheetForm,
  FormSheetBody,
} from '@/components/forms/form-sheet'
import { CheckboxDropdown } from '@/components/forms/checkbox-dropdown'
import { FieldShell } from '@/components/forms/field-shell'
import { useAppForm } from '@/components/forms/use-app-form'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { SheetFooter } from '@/components/ui/sheet'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import { useAuthorizedZoneCatalog } from '@/features/zones/hooks/use-authorized-zone-catalog'
import { ZoneChoiceStatus } from '@/features/zones/components/zone-choice-status'
import {
  zoneChoiceOptions,
  zoneChoiceTarget,
  zoneChoiceValue,
} from '@/features/zones/zone-choice-options'
import type { EnvironmentGrant, GrantableIdentity, PrincipalKind } from '../api'
import {
  grantDraft,
  grantPayload,
  grantRoleOptions,
  kindLabels,
  validateGrantDraft,
} from '../grant-draft'
import { accessError } from '../mutation-error'
import {
  useCreateEnvironmentGrant,
  useGrantableIdentities,
  useUpdateEnvironmentGrant,
} from '../queries'
import { principalOptions as identityOptions } from '../principal-options'

export function GrantFormSheet({
  environmentId,
  canManageOwners,
  readOnly,
  refreshError,
  grant,
  targetMissing,
  onClose,
}: {
  environmentId: string
  canManageOwners: boolean
  readOnly: boolean
  refreshError: ReactNode
  grant?: EnvironmentGrant
  targetMissing?: boolean
  onClose: () => void
}) {
  const create = useCreateEnvironmentGrant()
  const update = useUpdateEnvironmentGrant()
  const [search, setSearch] = useState('')
  const [selectedPrincipal, setSelectedPrincipal] =
    useState<GrantableIdentity>()
  const term = search.trim()
  const searchError = directorySearchError(term)
  const debouncedSearch = useDebouncedValue(term)
  const mutation = grant ? update : create
  // Once submitted, keep the result visible even if the new zone set
  // replaced the grant the editor was opened for.
  useEffect(() => {
    if (targetMissing && update.isIdle) onClose()
  }, [targetMissing, update.isIdle, onClose])
  const summary = useRef<HTMLDivElement>(null)
  const [defaults] = useState(() => grantDraft(grant))
  const form = useAppForm({
    defaultValues: defaults,
    validators: {
      onSubmit: ({ value }) =>
        !canManageOwners && value.role === 'owner'
          ? 'Only an environment owner or system administrator can grant the Owner role.'
          : validateGrantDraft(value),
    },
    onSubmitInvalid: () => summary.current?.focus(),
    onSubmit: async ({ value }) => {
      if (readOnly) return
      try {
        const body = grantPayload(value)
        if (grant) {
          await update.mutateAsync(
            {
              environmentId: environmentId,
              principalKind: grant.principal_kind,
              principalId: grant.principal_id,
              role: grant.role,
              data: body,
            },
            { onSuccess: onClose },
          )
        } else {
          await create.mutateAsync(
            {
              environmentId: environmentId,
              data: {
                principal_kind: value.principal_kind,
                principal_id: value.principal_id,
                ...body,
              },
            },
            { onSuccess: onClose },
          )
        }
      } catch {
        // Query owns the error; retain the editable draft for recovery.
      }
    },
  })
  const values = useStore(form.store, (state) => state.values)
  const pending = useStore(form.store, (state) => state.isSubmitting)
  const identities = useGrantableIdentities(
    environmentId,
    values.principal_kind,
    debouncedSearch,
    !grant && !searchError && term === debouncedSearch,
  )
  const isSearching =
    term !== debouncedSearch || (identities.isPending && !searchError)
  const zones = useAuthorizedZoneCatalog(
    environmentId,
    values.scope === 'selected_zones',
  )
  const choices = isSearching
    ? []
    : (identities.data?.pages.flatMap((page) => page.items) ?? [])
  if (
    selectedPrincipal &&
    !choices.some(
      ({ principal_id }) => principal_id === selectedPrincipal.principal_id,
    )
  )
    choices.unshift(selectedPrincipal)
  const principalOptions = identityOptions(choices)
  const selectedZoneTargets = values.zone_targets.map(zoneChoiceValue)
  const zoneOptions = zoneChoiceOptions(
    zones.items,
    selectedZoneTargets,
    zones.servers,
  )
  const close = () => {
    if (!pending) onClose()
  }

  return (
    <FormSheet
      onOpenChange={(open) => {
        if (!open) close()
      }}
      title={grant ? 'Edit selected zones' : 'Grant access'}
      closeDisabled={pending}
      error={
        (mutation.isError || refreshError) && (
          <>
            <MutationErrorAlert
              failed={mutation.isError}
              {...accessError(mutation.error, 'Access change failed')}
            />
            {refreshError}
          </>
        )
      }
    >
      <FormSheetForm onSubmit={() => form.handleSubmit()}>
        <form.AppForm>
          <form.FormFields>
            <FormSheetBody>
              <div className="grid gap-4">
                {!grant ? (
                  <>
                    <form.AppField
                      name="principal_kind"
                      listeners={{
                        onChange: () => {
                          form.setFieldValue('principal_id', '')
                          setSelectedPrincipal(undefined)
                        },
                      }}
                    >
                      {(field) => (
                        <field.SelectField
                          label="Principal kind"
                          options={Object.entries(kindLabels).map(
                            ([value, label]) => ({
                              value: value as PrincipalKind,
                              label,
                            }),
                          )}
                        />
                      )}
                    </form.AppField>
                    <form.AppField
                      name="role"
                      listeners={{
                        onChange: ({ value }) => {
                          if (value === 'owner')
                            form.setFieldValue('scope', 'all_zones')
                        },
                      }}
                    >
                      {(field) => (
                        <field.SelectField
                          label="Environment role"
                          options={grantRoleOptions(canManageOwners)}
                        />
                      )}
                    </form.AppField>
                    <FieldShell
                      fieldId="principal-search"
                      label="Search principals"
                    >
                      <Input
                        id="principal-search"
                        type="search"
                        aria-invalid={Boolean(searchError) || undefined}
                        value={search}
                        onChange={(event) => setSearch(event.target.value)}
                        onKeyDown={(event) => {
                          if (event.key === 'Enter') event.preventDefault()
                        }}
                        disabled={pending}
                      />
                    </FieldShell>
                    {searchError ? (
                      <p className="field-error" role="alert">
                        {searchError}
                      </p>
                    ) : identities.isError && !isSearching ? (
                      <p className="field-error" role="alert">
                        Principals could not be loaded.
                      </p>
                    ) : null}
                    <form.AppField
                      name="principal_id"
                      listeners={{
                        onChange: ({ value }) =>
                          setSelectedPrincipal(
                            choices.find((item) => item.principal_id === value),
                          ),
                      }}
                    >
                      {(field) => (
                        <field.SelectField
                          label="Principal"
                          placeholder={
                            isSearching
                              ? 'Loading principals…'
                              : principalOptions.length
                                ? `Choose a ${kindLabels[values.principal_kind].toLowerCase()}`
                                : 'No principals found'
                          }
                          disabled={!principalOptions.length}
                          options={principalOptions}
                        />
                      )}
                    </form.AppField>
                    {identities.hasNextPage && !isSearching ? (
                      <Button
                        type="button"
                        variant="secondary"
                        disabled={pending || identities.isFetchingNextPage}
                        onClick={() => void identities.fetchNextPage()}
                      >
                        {identities.isFetchingNextPage
                          ? 'Loading…'
                          : 'Load more principals'}
                      </Button>
                    ) : null}
                    <form.AppField name="scope">
                      {(field) => (
                        <field.SelectField
                          label="Zone scope"
                          disabled={values.role === 'owner'}
                          options={[
                            { value: 'all_zones', label: 'All zones' },
                            {
                              value: 'selected_zones',
                              label: 'Selected zones',
                            },
                          ]}
                        />
                      )}
                    </form.AppField>
                  </>
                ) : (
                  <p className="secondary-note">
                    {grant.principal_name ??
                      grant.principal_email ??
                      'Principal'}{' '}
                    · {grant.role}
                  </p>
                )}
                {values.scope === 'selected_zones' ? (
                  <>
                    <p className="secondary-note-compact">
                      Choose each zone by its name. The server name is shown
                      when a zone exists on more than one connection.
                    </p>
                    <CheckboxDropdown
                      label="Choose zones"
                      options={zoneOptions}
                      selected={selectedZoneTargets}
                      disabled={pending || zones.isPending}
                      emptyLabel="No accessible zones"
                      onChange={(selected) => {
                        const targets = selected.map(zoneChoiceTarget)
                        form.setFieldValue('zone_targets', targets)
                      }}
                    />
                    <ZoneChoiceStatus zones={zones} disabled={pending} />
                  </>
                ) : null}
              </div>
              <form.Subscribe selector={(state) => state.errors}>
                {(errors) => (
                  <div ref={summary} tabIndex={-1}>
                    {errors[0] ? (
                      <p className="field-error" role="alert">
                        {errors[0]}
                      </p>
                    ) : null}
                  </div>
                )}
              </form.Subscribe>
            </FormSheetBody>
            <SheetFooter>
              <Button
                type="button"
                variant="secondary"
                disabled={pending}
                onClick={close}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                aria-busy={pending || undefined}
                disabled={pending || readOnly}
              >
                {pending ? 'Saving…' : grant ? 'Save zones' : 'Grant access'}
              </Button>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
