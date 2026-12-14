import TextInput from './TextInput'
import './OperatorField.css'

type OperatorFieldProps = {
  operator: string
  onChange: (name: string) => void
}

/**
 * The operator name recorded with every offensive action (#107). Shown wherever an offensive
 * action can be taken; the name is remembered in the browser (useOperator). Until there is real
 * authentication the operator names themselves, which the audit log makes explicit.
 */
function OperatorField({ operator, onChange }: OperatorFieldProps) {
  return (
    <div className="operator-field">
      <TextInput
        label="Operator"
        placeholder="Your name"
        value={operator}
        onChange={(event) => onChange(event.target.value)}
        hint="Recorded with every offensive action in the audit log."
        autoComplete="off"
      />
    </div>
  )
}

export default OperatorField
