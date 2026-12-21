import { createContext, useContext } from 'react'

type LogoutAction = {
  isPending: boolean
  isError: boolean
  mutate: () => void
}

export const LogoutContext = createContext<LogoutAction | null>(null)

export function useLogoutAction() {
  const logout = useContext(LogoutContext)
  if (!logout) throw new Error('Logout requires a session boundary')
  return logout
}
