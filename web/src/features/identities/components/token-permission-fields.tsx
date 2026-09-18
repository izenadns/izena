import { Button } from '@/components/ui/button'
import { newGrantDraft, type TokenGrantDraft } from '../personal-token-draft'
import { TokenGrantEditor } from './token-grant-editor'

export function TokenPermissionFields({
  allAccess,
  onAllAccessChange,
  grants,
  onGrantsChange,
  environments,
  disabled,
}: {
  allAccess: boolean
  onAllAccessChange: (value: boolean) => void
  grants: TokenGrantDraft[]
  onGrantsChange: (value: TokenGrantDraft[]) => void
  environments: { id: string; name: string }[]
  disabled: boolean
}) {
  return (
    <>
      <label className="choice-row">
        <input
          type="checkbox"
          checked={allAccess}
          disabled={disabled}
          onChange={(event) => onAllAccessChange(event.target.checked)}
        />
        <span>Use all my current permissions</span>
      </label>
      {!allAccess ? (
        <div className="grid gap-4">
          {grants.map((grant, index) => (
            <section
              key={grant.key}
              className="border-border grid gap-3 border-t pt-3"
            >
              <div className="flex items-center justify-between">
                <h3 className="label">Grant {index + 1}</h3>
                {grants.length > 1 ? (
                  <Button
                    type="button"
                    variant="outline"
                    size="compact"
                    disabled={disabled}
                    onClick={() =>
                      onGrantsChange(grants.filter((_, i) => i !== index))
                    }
                  >
                    Remove
                  </Button>
                ) : null}
              </div>
              <TokenGrantEditor
                value={grant}
                environments={environments}
                disabled={disabled}
                onChange={(value) =>
                  onGrantsChange(
                    grants.map((item, i) => (i === index ? value : item)),
                  )
                }
              />
            </section>
          ))}
          <Button
            type="button"
            variant="secondary"
            disabled={disabled || grants.length >= 100}
            onClick={() => onGrantsChange([...grants, newGrantDraft()])}
          >
            Add permission grant
          </Button>
        </div>
      ) : null}
    </>
  )
}
