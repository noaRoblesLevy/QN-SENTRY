import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { OctagonX, Swords, Target } from 'lucide-react'
import { api } from '../api'
import type { Client, Domain, OffensiveRun } from '../types'
import { useAsync } from '../hooks/useAsync'
import { isOffensiveRunActive, OFFENSIVE_STATUS_LABELS } from '../lib/labels'
import { plural } from '../lib/format'
import Button from './Button'
import ConfirmButton from './ConfirmButton'
import OperatorField from './OperatorField'
import Panel from './Panel'
import RelativeTime from './RelativeTime'
import StatusBadge from './StatusBadge'
import TextInput from './TextInput'
import { EmptyState } from './States'
import './OffensivePanel.css'

const RUNS_POLL_MS = 3_000

type OffensivePanelProps = {
  client: Client
  operator: string
  setOperator: (name: string) => void
  /** Reload the client after a domain's lab-target flag changes */
  reload: () => void
}

/**
 * The offensive phase on the client: mark a lab target we own (#100), start a run against it
 * with an explicit human confirmation (#101), and the global kill switch (#107). The run itself
 * (approving each step, the attack chain, ATT&CK) is on its own page.
 */
function OffensivePanel({ client, operator, setOperator, reload }: OffensivePanelProps) {
  const verified = client.domains.filter((domain) => domain.verified)
  const labTargets = verified.filter((domain) => domain.lab_target)
  const [killError, setKillError] = useState<string>()
  const [killResult, setKillResult] = useState<string>()

  if (verified.length === 0) return null

  async function pressKillSwitch() {
    setKillError(undefined)
    setKillResult(undefined)
    try {
      const { stopped } = await api.killSwitch(operator.trim())
      setKillResult(`Kill switch pressed: ${plural(stopped, 'run')} stopped.`)
    } catch (err) {
      setKillError(err instanceof Error ? err.message : 'Could not press the kill switch.')
    }
  }

  return (
    <Panel
      title="Offensive testing"
      meta="Active exploitation only against a lab we own (#100). Every action is recorded in the audit log."
    >
      <OperatorField operator={operator} onChange={setOperator} />

      {labTargets.length === 0 ? (
        <EmptyState title="No lab targets yet">
          Mark a domain you own and run as a lab below to open it to active exploitation.
        </EmptyState>
      ) : (
        <div className="lab-targets">
          {labTargets.map((domain) => (
            <LabTargetCard key={domain.id} domain={domain} operator={operator} reload={reload} />
          ))}
        </div>
      )}

      {verified.some((domain) => !domain.lab_target) && (
        <div className="mark-lab">
          <h3>Mark a lab target</h3>
          <p className="muted">A lab target is a domain you own and run as a test environment, never a real client.</p>
          {verified
            .filter((domain) => !domain.lab_target)
            .map((domain) => (
              <MarkLabTarget key={domain.id} domain={domain} operator={operator} reload={reload} />
            ))}
        </div>
      )}

      <div className="kill-switch-row">
        <div>
          <strong>Emergency kill switch</strong>
          <p className="muted">Stops every active offensive run, on every lab target, at once.</p>
        </div>
        <ConfirmButton
          label="Kill switch"
          confirmLabel="Stop all runs"
          icon={<OctagonX size={16} strokeWidth={1.5} aria-hidden="true" />}
          message="Stops every active offensive run immediately."
          onConfirm={pressKillSwitch}
        />
      </div>
      {killResult && (
        <p className="inline-alert" role="status">
          {killResult}
        </p>
      )}
      {killError && (
        <p className="field-error" role="alert">
          {killError}
        </p>
      )}
    </Panel>
  )
}

/** Mark one verified domain as a lab target, with the URL the lab's attackable app answers on. */
function MarkLabTarget({ domain, operator, reload }: { domain: Domain; operator: string; reload: () => void }) {
  const [open, setOpen] = useState(false)
  const [labUrl, setLabUrl] = useState(`https://dev.${domain.name}`)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  async function mark() {
    if (!operator.trim()) {
      setError('Enter an operator name first.')
      return
    }
    setBusy(true)
    setError(undefined)
    try {
      await api.setLabTarget(domain.id, operator.trim(), true, labUrl.trim())
      setOpen(false)
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not mark the lab target.')
    } finally {
      setBusy(false)
    }
  }

  if (!open) {
    return (
      <div className="mark-lab-row">
        <span className="mono">{domain.name}</span>
        <Button
          variant="ghost"
          icon={<Target size={16} strokeWidth={1.5} aria-hidden="true" />}
          onClick={() => setOpen(true)}
        >
          Mark as lab target
        </Button>
      </div>
    )
  }

  return (
    <div className="mark-lab-form">
      <TextInput
        label={`Lab URL for ${domain.name}`}
        value={labUrl}
        onChange={(event) => setLabUrl(event.target.value)}
        hint="Where the lab's attackable app answers. Must be the domain itself or a subdomain of it."
        error={error}
        disabled={busy}
      />
      <div className="mark-lab-actions">
        <Button onClick={mark} disabled={busy}>
          {busy ? 'Saving...' : 'Mark as lab target'}
        </Button>
        <Button variant="ghost" onClick={() => setOpen(false)} disabled={busy}>
          Cancel
        </Button>
      </div>
    </div>
  )
}

/** A lab target: its URL, how to start a run, its run history, and how to unmark it. */
function LabTargetCard({ domain, operator, reload }: { domain: Domain; operator: string; reload: () => void }) {
  const navigate = useNavigate()
  const { data: runs } = useAsync(`offensive-runs-${domain.id}`, () => api.listOffensiveRuns(domain.id), {
    pollInterval: (list) => (list.some((run) => isOffensiveRunActive(run.status)) ? RUNS_POLL_MS : null),
  })
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()

  const activeRun = runs?.find((run) => isOffensiveRunActive(run.status))

  async function startRun() {
    if (!operator.trim()) {
      setError('Enter an operator name first.')
      return
    }
    setBusy(true)
    setError(undefined)
    try {
      const run = await api.startOffensiveRun(domain.id, operator.trim(), confirmed)
      navigate(`/offensive/runs/${run.id}`)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not start the run.')
      setBusy(false)
    }
  }

  async function unmark() {
    await api.setLabTarget(domain.id, operator.trim(), false, null)
    reload()
  }

  return (
    <div className="lab-target-card">
      <div className="lab-target-head">
        <div>
          <h3 className="mono">{domain.name}</h3>
          {domain.lab_url && <p className="lab-url mono muted">{domain.lab_url}</p>}
        </div>
        <ConfirmButton
          label="Unmark"
          confirmLabel="Unmark lab target"
          message={`Stops ${domain.name} being a lab target. It can no longer be attacked.`}
          onConfirm={unmark}
        />
      </div>

      {activeRun ? (
        <div className="lab-target-active">
          <StatusBadge kind="offensive" status={activeRun.status} />
          <span className="muted">A run is active.</span>
          <Link className="button button-primary" to={`/offensive/runs/${activeRun.id}`}>
            Open run
          </Link>
        </div>
      ) : (
        <div className="start-run">
          <label className="confirm-check">
            <input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />I am
            authorized to attack this target.
          </label>
          <Button
            variant="primary"
            icon={<Swords size={16} strokeWidth={1.5} aria-hidden="true" />}
            onClick={startRun}
            disabled={busy || !confirmed || !operator.trim()}
            title={operator.trim() ? undefined : 'Enter an operator name first'}
          >
            {busy ? 'Starting...' : 'Start offensive run'}
          </Button>
        </div>
      )}
      {error && (
        <p className="field-error" role="alert">
          {error}
        </p>
      )}

      {runs && runs.length > 0 && (
        <table className="data-table lab-runs">
          <thead>
            <tr>
              <th scope="col">Run</th>
              <th scope="col">Started</th>
              <th scope="col">Status</th>
              <th scope="col" className="actions">
                <span className="visually-hidden">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {runs.map((run: OffensiveRun) => (
              <tr key={run.id}>
                <td>#{run.id}</td>
                <td>
                  <RelativeTime iso={run.created_at} /> by {run.started_by}
                </td>
                <td>
                  <StatusBadge kind="offensive" status={run.status} />
                  <span className="visually-hidden">{OFFENSIVE_STATUS_LABELS[run.status]}</span>
                </td>
                <td className="actions">
                  <Link to={`/offensive/runs/${run.id}`}>Open</Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {runs && runs.length === 0 && !activeRun && <p className="muted no-runs">No runs yet.</p>}
    </div>
  )
}

export default OffensivePanel
