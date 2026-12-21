import { createContext } from 'react'

export type OneTimeSecretPhase = 'idle' | 'pending' | 'visible'

type OneTimeSecretGuardValue = {
  phase: OneTimeSecretPhase
  notice: string | undefined
  setPhase: (phase: OneTimeSecretPhase) => void
}

export const OneTimeSecretGuardContext =
  createContext<OneTimeSecretGuardValue | null>(null)
