import { useRef, useState } from 'react'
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
import {
  zoneChoiceOptions,
  zoneChoiceTarget,
  zoneChoiceValue,
} from '@/features/zones/zone-choice-options'
import type { EnvironmentGrant, PrincipalKind } from '../api'
import {
  grantDraft,
  grantPayload,
  grantRoleOptions,
  kindLabels,
  validateGrantDraft,
} from '../grant-draft'
import {
  useCreateEnvironmentGrant,
  useGrantableIdentities,
  useUpdateEnvironmentGrant,
} from '../queries'
import { principalOptions as identityOptions } from '../principal-options'

export function GrantFormSheet({
  environmentId,
  canManageOwners,
  grant,
  onClose,
}: {
  environmentId: string
  canManageOwners: boolean
  grant?: EnvironmentGrant
  onClose: () => void
}) {
  const create = useCreateEnvironmentGrant()
  const update = useUpdateEnvironmentGrant()
  const [search, setSearch] = useState('')
  const [selectedPrincipal, setSelectedPrincipal] = useState<{
    value: string
    label: string
  }>()
  const term = search.trim()
  const debouncedSearch = useDebouncedValue(term)
  const mutation = grant ? update : create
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
      try {
        const body = grantPayload(value)
        if (grant) {
          await update.mutateAsync({
            environmentId: environmentId,
            principalKind: grant.principal_kind,
            principalId: grant.principal_id,
            role: grant.role,
            data: body,
          })
        } else {
          await create.mutateAsync({
            environmentId: environmentId,
            data: {
              principal_kind: value.principal_kind,
              principal_id: value.principal_id,
              ...body,
            },
          })
        }
        onClose()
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
    !grant && term === debouncedSearch,
  )
  const isSearching = term !== debouncedSearch || identities.isPending
  const zones = useAuthorizedZoneCatalog(
    environmentId,
    values.scope === 'selected_zones',
  )
  const principalOptions = identityOptions(
    isSearching
      ? []
      : (identities.data?.pages.flatMap((page) => page.items) ?? []),
  )
  if (
    selectedPrincipal &&
    !principalOptions.some(({ value }) => value === selectedPrincipal.value)
  ) {
    principalOptions.unshift(selectedPrincipal)
  }
  const selectedZoneTargets = values.zone_targets.map(zoneChoiceValue)
  const zoneOptions = zoneChoiceOptions(zones.items, selectedZoneTargets)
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
        mutation.isError ? (
          <MutationErrorAlert
            failed={mutation.isError}
            error={mutation.error}
            title="Access change failed"
            fallback="The result could not be confirmed. Check current grants before retrying."
          />
        ) : null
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
                        maxLength={128}
                        value={search}
                        onChange={(event) => setSearch(event.target.value)}
                        onKeyDown={(event) => {
                          if (event.key === 'Enter') event.preventDefault()
                        }}
                        disabled={pending}
                      />
                    </FieldShell>
                    {identities.isError && !isSearching ? (
                      <p className="field-error" role="alert">
                        Principals could not be loaded.
                      </p>
                    ) : null}
                    <form.AppField
                      name="principal_id"
                      listeners={{
                        onChange: ({ value }) =>
                          setSelectedPrincipal(
                            principalOptions.find(
                              (option) => option.value === value,
                            ),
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
                    {zones.isError ? (
                      <p className="field-error" role="alert">
                        Zone choices could not be loaded. Refresh the page to
                        try again.
                      </p>
                    ) : null}
                    {zones.partial && !zones.isError ? (
                      <p className="secondary-note-compact">
                        Some connections are unavailable. Only the zones shown
                        can be selected.
                      </p>
                    ) : null}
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
              <Button type="submit" disabled={pending}>
                {pending ? 'Saving…' : grant ? 'Save zones' : 'Grant access'}
              </Button>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
