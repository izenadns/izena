import { createFormHook } from '@tanstack/react-form'

import { TextField } from './text-field'
import { SelectField } from './select-field'
import { FormFields } from './form-fields'
import { SubmitButton } from './submit-button'
import { fieldContext, formContext } from '@/components/forms/form-context'

export const { useAppForm } = createFormHook({
  fieldComponents: { TextField, SelectField },
  formComponents: { SubmitButton, FormFields },
  fieldContext,
  formContext,
})
