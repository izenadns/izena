import { useContext } from 'react'
import { OneTimeSecretGuardContext } from './context'

export function useOneTimeSecretGuard() {
  const guard = useContext(OneTimeSecretGuardContext)
  if (!guard) {
    throw new Error(
      'useOneTimeSecretGuard must be used within the application shell',
    )
  }
  return guard
}
