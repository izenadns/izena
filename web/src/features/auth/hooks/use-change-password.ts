import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { isApiError, isUnauthorized } from '@/lib/api/errors'
import { changePassword } from '../api'
import { clearProtectedQueryData, sessionQueryOptions } from '../queries'
import { queryKeys } from '@/lib/query/query-keys'
import { sanitizePostAuthRedirect } from '@/lib/routing/navigation'

export function useChangePassword(returnTo: string) {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const safeReturnTo = sanitizePostAuthRedirect(returnTo)
  const navigateToSessionEnded = async () => {
    await clearProtectedQueryData(queryClient)
    await navigate({
      to: '/session/ended',
      search: { reason: 'expired', redirect: safeReturnTo },
      replace: true,
      ignoreBlocker: true,
    })
  }

  return useMutation({
    gcTime: 0,
    mutationFn: changePassword,
    onMutate: () =>
      queryClient.getQueryData(sessionQueryOptions().queryKey)
        ?.password_change_required,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.auth.session })
      await navigate({
        href: safeReturnTo,
        replace: true,
      })
    },
    onError: async (error, _newPassword, wasRequired) => {
      if (isUnauthorized(error)) {
        await navigateToSessionEnded()
        return
      }

      if (!isApiError(error) || error.status !== 403) return

      try {
        const session = await queryClient.fetchQuery({
          ...sessionQueryOptions(),
          staleTime: 0,
        })
        if (wasRequired && !session.password_change_required) {
          await navigate({
            href: safeReturnTo,
            replace: true,
          })
        }
      } catch (refreshError) {
        if (isUnauthorized(refreshError)) {
          await navigateToSessionEnded()
        }
      }
    },
  })
}
