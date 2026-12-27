import { directorySearchError } from '@/lib/routing/table-search'
import { type ReactNode, useEffect, useRef, useState } from 'react'
import { useStore } from '@tanstack/react-form'

import {
  FormSheet,
  FormSheetForm,
  FormSheetBody,
} from '@/components/forms/form-sheet'
import { FieldShell } from '@/components/forms/field-shell'
import { useAppForm } from '@/components/forms/use-app-form'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { SheetFooter } from '@/components/ui/sheet'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import { grantCatalog } from '../product-grants'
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
  // Once submitted, keep the result visible even if the new target set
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
              environmentId,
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
              environmentId,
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
  const { selection } = grantCatalog
  const close = () => {
    if (!pending) onClose()
  }

  return (
    <FormSheet
      onOpenChange={(open) => {
        if (!open) close()
      }}
      title={
        grant ? `Edit selected ${selection?.item ?? 'item'}s` : 'Grant access'
      }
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
                            form.setFieldValue('scope', 'environment')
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
                    {selection ? (
                      <form.AppField name="scope">
                        {(field) => (
                          <field.SelectField
                            label={`${selection.item[0]?.toUpperCase()}${selection.item.slice(1)} scope`}
                            disabled={values.role === 'owner'}
                            options={[
                              {
                                value: 'environment',
                                label: `All ${selection.item}s`,
                              },
                              {
                                value: 'selected_items',
                                label: `Selected ${selection.item}s`,
                              },
                            ]}
                          />
                        )}
                      </form.AppField>
                    ) : null}
                  </>
                ) : (
                  <p className="secondary-note">
                    {grant.principal_name ??
                      grant.principal_email ??
                      'Principal'}{' '}
                    · {grant.role}
                  </p>
                )}
                {selection && values.scope === 'selected_items' ? (
                  <>
                    <p className="secondary-note-compact">{selection.help}</p>
                    <selection.ItemPicker
                      environmentId={environmentId}
                      selected={values.targets}
                      disabled={pending}
                      onChange={(targets) =>
                        form.setFieldValue('targets', targets)
                      }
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
              <Button
                type="submit"
                aria-busy={pending || undefined}
                disabled={pending || readOnly}
              >
                {pending
                  ? 'Saving…'
                  : grant
                    ? `Save ${selection?.item ?? 'item'}s`
                    : 'Grant access'}
              </Button>
            </SheetFooter>
          </form.FormFields>
        </form.AppForm>
      </FormSheetForm>
    </FormSheet>
  )
}
