import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useLocation, useNavigate } from '@tanstack/react-router'
import { clearProtectedQueryData } from '../queries'
import { queryKeys } from '@/lib/query/query-keys'
import { logoutSession } from '../api'
import { sanitizePostAuthRedirect } from '@/lib/routing/navigation'

export function useLogout(onUnconfirmed: () => void) {
  const navigate = useNavigate()
  const location = useLocation()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: logoutSession,
    retry: false,
    networkMode: 'always',
    onError: () => {
      onUnconfirmed()
      return queryClient.refetchQueries({
        queryKey: queryKeys.auth.session,
        exact: true,
      })
    },
    onSuccess: async (reason) => {
      await navigate({
        to: '/session/ended',
        search: {
          reason,
          redirect:
            reason === 'expired'
              ? sanitizePostAuthRedirect(location.href)
              : '/',
        },
        replace: true,
        ignoreBlocker: true,
      })
      await clearProtectedQueryData(queryClient)
    },
  })
}
