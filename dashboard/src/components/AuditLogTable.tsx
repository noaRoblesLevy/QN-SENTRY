import type { AuditEntry } from '../types'
import { AUDIT_ACTION_LABELS } from '../lib/labels'
import RelativeTime from './RelativeTime'
import { EmptyState } from './States'
import './AuditLogTable.css'

type AuditLogTableProps = {
  entries: AuditEntry[]
}

// Refusals and blocks read as a warning; everything else is a normal record.
const WARN_RESULTS = new Set(['refused', 'failed', 'stopped'])

/** The append-only offensive audit log (#107): every action, its operator, and the result. */
function AuditLogTable({ entries }: AuditLogTableProps) {
  if (entries.length === 0) {
    return <EmptyState title="No audit entries yet">Offensive actions are recorded here as they happen.</EmptyState>
  }
  return (
    <table className="data-table audit-table">
      <thead>
        <tr>
          <th scope="col">Time</th>
          <th scope="col">Action</th>
          <th scope="col">Operator</th>
          <th scope="col">Result</th>
          <th scope="col">Detail</th>
        </tr>
      </thead>
      <tbody>
        {entries.map((entry) => (
          <tr key={entry.id}>
            <td className="audit-time">
              <RelativeTime iso={entry.created_at} />
            </td>
            <td>
              {AUDIT_ACTION_LABELS[entry.action] ?? entry.action}
              {entry.technique && <span className="audit-technique mono"> {entry.technique}</span>}
            </td>
            <td>{entry.operator}</td>
            <td>
              <span className={WARN_RESULTS.has(entry.result) ? 'audit-result warn' : 'audit-result'}>
                {entry.result}
              </span>
            </td>
            <td className="audit-detail">{entry.detail}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export default AuditLogTable
