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
import type { EnvironmentGrantCreateRequest } from '../api'

type Role = EnvironmentGrantCreateRequest['role']

const grantRoles: Array<{ role: Role; grants: string; scope: string }> = [
  {
    role: 'owner',
    grants:
      'Manage the environment, including ownership and deletion. Create and delete zones.',
    scope: 'Environment-wide',
  },
  {
    role: 'admin',
    grants:
      'Manage DNSSEC and SOA for granted zones. Environment-wide admins can also rename the environment and manage server connections and non-owner grants.',
    scope: 'All zones or selected zones',
  },
  {
    role: 'operator',
    grants: 'Read and write DNS records on existing zones.',
    scope: 'All zones or selected zones',
  },
  {
    role: 'viewer',
    grants: 'Read zones, servers, and activity without mutation access.',
    scope: 'All zones or selected zones',
  },
]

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
            {grantRoles.map(({ role, grants, scope }) => (
              <div key={role} className="py-3 first:pt-0 last:pb-0">
                <dt className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <Badge>{role}</Badge>
                  <span className="label">{scope}</span>
                </dt>
                <dd className="secondary-note mt-2">{grants}</dd>
              </div>
            ))}
          </dl>
        </DialogBody>
      </DialogContent>
    </Dialog>
  )
}
