import type { CheckboxDropdownOption } from './checkbox-dropdown'

/** Keep saved selections visible when the current choice catalog is incomplete. */
export function retainSelectedOptions(
  options: readonly CheckboxDropdownOption[],
  selected: readonly string[],
  unavailable: (value: string) => CheckboxDropdownOption,
): CheckboxDropdownOption[] {
  const result = [...options]
  const known = new Set(options.map((option) => option.value))
  for (const value of selected) {
    if (known.has(value)) continue
    result.push(unavailable(value))
    known.add(value)
  }
  return result
}
