import { createContext } from 'react'

export type OneTimeSecretPhase = 'idle' | 'pending' | 'visible'

type OneTimeSecretGuardValue = {
  visible: boolean
  pending: boolean
  setPhase: (phase: OneTimeSecretPhase) => void
}

export const OneTimeSecretGuardContext =
  createContext<OneTimeSecretGuardValue | null>(null)
