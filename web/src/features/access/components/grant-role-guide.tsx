import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog'
import { grantRoleOptions } from '../grant-draft'
import { grantCatalog } from '../product-grants'

const { selection } = grantCatalog
const roleGuide = {
  owner: 'Manage the environment, including ownership and deletion.',
  admin:
    'Environment-wide admins can rename the environment and manage non-owner grants.',
  operator: 'Read activity and, with environment-wide access, view grants.',
  viewer:
    'Read activity without making changes. Environment-wide viewers can also view grants.',
}

export function GrantRoleGuide() {
  return (
    <Dialog>
      <DialogTrigger asChild>
        <Button
          type="button"
          variant="outline"
          size="compact"
          aria-label="About grant roles"
        >
          <svg
            aria-hidden="true"
            width="12"
            height="12"
            viewBox="0 0 16 16"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
          >
            <circle cx="8" cy="8" r="6.5" />
            <path d="M8 7.5v3.25" />
            <circle
              cx="8"
              cy="5.25"
              r=".75"
              fill="currentColor"
              stroke="none"
            />
          </svg>
        </Button>
      </DialogTrigger>
      <DialogContent size="compact" aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>Grant roles</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <dl className="divide-border divide-y">
            {grantRoleOptions(true).map(({ value: role }) => (
              <div key={role} className="py-3 first:pt-0 last:pb-0">
                <dt className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <Badge>{role}</Badge>
                  {role === 'owner' ? (
                    <span className="label">Environment-wide</span>
                  ) : selection ? (
                    <span className="label">{`All ${selection.item}s or selected ${selection.item}s`}</span>
                  ) : null}
                </dt>
                <dd className="secondary-note mt-2">
                  {roleGuide[role]}
                  {selection && ` ${selection.roleDetails[role]}`}
                </dd>
              </div>
            ))}
          </dl>
        </DialogBody>
      </DialogContent>
    </Dialog>
  )
}
