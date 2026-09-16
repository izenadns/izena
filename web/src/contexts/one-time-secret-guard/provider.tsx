import { useState, type ReactNode } from 'react'
import { OneTimeSecretGuardContext, type OneTimeSecretPhase } from './context'

export function OneTimeSecretGuardProvider({
  children,
}: {
  children: ReactNode
}) {
  const [phase, setPhase] = useState<OneTimeSecretPhase>('idle')
  return (
    <OneTimeSecretGuardContext.Provider
      value={{
        visible: phase === 'visible',
        pending: phase === 'pending',
        setPhase,
      }}
    >
      {children}
    </OneTimeSecretGuardContext.Provider>
  )
}
