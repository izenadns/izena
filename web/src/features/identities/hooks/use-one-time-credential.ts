import { useBlocker } from '@tanstack/react-router'
import { useEffect, useState } from 'react'

import { useOneTimeSecretGuard } from '@/contexts/one-time-secret-guard/use-one-time-secret-guard'
import type { OneTimeCredential } from '../api'

export function validateTokenName({ value }: { value: string }) {
  const name = value.trim()
  if (!name) return 'Enter a token name.'
  if (name.includes('\0'))
    return 'Remove the null character from the token name.'
  if (Array.from(name).length > 128) return 'Use 128 characters or fewer.'
  return undefined
}

export function useOneTimeCredential<Body>(
  issue: {
    mutateAsync: (body: Body) => Promise<OneTimeCredential>
    reset: () => void
  },
  mutationPending: boolean,
) {
  const { phase, notice, setPhase } = useOneTimeSecretGuard()
  const [secret, setSecret] = useState<OneTimeCredential | null>(null)
  const pending = phase === 'pending' || mutationPending
  const protectedWork = pending || secret !== null

  useBlocker({
    shouldBlockFn: () => protectedWork,
    enableBeforeUnload: protectedWork,
    disabled: !protectedWork,
  })
  useEffect(() => () => setPhase('idle'), [setPhase])

  async function issueCredential(body: Body) {
    if (protectedWork || notice) return
    setPhase('pending')
    let issued: OneTimeCredential
    try {
      issued = await issue.mutateAsync(body)
    } catch {
      setPhase('idle')
      return
    }
    setSecret(issued)
    setPhase('visible')
    issue.reset()
  }

  function acknowledge() {
    setSecret(null)
    setPhase('idle')
  }

  function forgetRevoked(tokenId: string) {
    if (secret?.id !== tokenId) return false
    acknowledge()
    return true
  }

  return {
    pending,
    notice,
    protectedWork,
    secret,
    issueCredential,
    acknowledge,
    forgetRevoked,
  }
}
