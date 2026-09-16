import type { CheckboxDropdownOption } from './checkbox-dropdown'

/** Number colliding readable labels while retaining each option's identity. */
export function disambiguateOptionLabels(
  options: readonly CheckboxDropdownOption[],
  reservedLabels: readonly string[] = [],
): CheckboxDropdownOption[] {
  const counts = new Map<string, number>()
  const used = new Set(reservedLabels)
  for (const { label } of options) {
    counts.set(label, (counts.get(label) ?? 0) + 1)
    used.add(label)
  }
  const indexes = new Map<string, number>()
  return options.map((option) => {
    if (
      counts.get(option.label) === 1 &&
      !reservedLabels.includes(option.label)
    )
      return option
    let index = indexes.get(option.label) ?? 0
    let label: string
    do {
      label = `${option.label} · ${++index}`
    } while (used.has(label))
    indexes.set(option.label, index)
    used.add(label)
    return { ...option, label }
  })
}
