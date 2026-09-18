import type { GrantableIdentity } from './api'

/** Keep IDs out of readable labels unless two identities would look identical. */
export function principalOptions(identities: readonly GrantableIdentity[]) {
  const label = (identity: GrantableIdentity) =>
    identity.email && identity.email !== identity.name
      ? `${identity.name} · ${identity.email}`
      : identity.name
  const counts = new Map<string, number>()
  for (const identity of identities) {
    const key = label(identity)
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  return identities.map((identity) => ({
    value: identity.principal_id,
    label:
      (counts.get(label(identity)) ?? 0) > 1
        ? `${label(identity)} · ${identity.principal_id}`
        : label(identity),
  }))
}
