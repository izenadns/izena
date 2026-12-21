import { distinguishById } from '@/components/forms/disambiguate-option-labels'
import type { GrantableIdentity } from './api'

/** Keep IDs out of readable labels unless two identities would look identical. */
export function principalOptions(identities: readonly GrantableIdentity[]) {
  const label = (identity: GrantableIdentity) =>
    identity.email && identity.email !== identity.name
      ? `${identity.name} · ${identity.email}`
      : identity.name
  const distinguish = distinguishById(identities.map(label))
  return identities.map((identity) => ({
    value: identity.principal_id,
    label: distinguish(label(identity), identity.principal_id),
  }))
}
