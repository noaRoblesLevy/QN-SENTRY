import { useCallback, useState } from 'react'

// Every offensive action is attributed to an operator in the audit log (#107). Until there is
// real authentication, the operator names themselves once; the name is kept in the browser so
// it does not have to be typed for every approval. This is a known limitation, documented with
// the backend's Operator field.
const STORAGE_KEY = 'qn-sentry-operator'

function read(): string {
  try {
    return localStorage.getItem(STORAGE_KEY) ?? ''
  } catch {
    // localStorage can be blocked (private mode); the operator is then asked each session
    return ''
  }
}

/** The operator name for offensive actions, remembered in the browser. */
export function useOperator(): [string, (name: string) => void] {
  const [operator, setOperatorState] = useState(read)

  const setOperator = useCallback((name: string) => {
    const trimmed = name.trim()
    setOperatorState(trimmed)
    try {
      if (trimmed) localStorage.setItem(STORAGE_KEY, trimmed)
      else localStorage.removeItem(STORAGE_KEY)
    } catch {
      // Keep it in memory for this session even when it cannot be persisted
    }
  }, [])

  return [operator, setOperator]
}
