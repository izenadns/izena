export interface PasswordPolicy {
  min_length: number
  max_length: number
}

export function validatePasswordConfirmation(value: {
  password: string
  confirmation: string
}) {
  return value.password && value.password !== value.confirmation
    ? { fields: { confirmation: 'Passwords do not match.' } }
    : undefined
}

export function validatePassword(
  value: string,
  policy: PasswordPolicy,
): string | undefined {
  if (/[\r\n]/.test(value)) return 'Use a password without line breaks.'
  const length = Array.from(value).length
  if (length < policy.min_length)
    return `Use at least ${policy.min_length} characters.`
  if (length > policy.max_length)
    return `Use at most ${policy.max_length} characters.`
  if (new TextEncoder().encode(value).length > 72)
    return 'Use a password of at most 72 UTF-8 bytes.'
  return undefined
}
