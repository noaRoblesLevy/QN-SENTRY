import { useState } from 'react'
import { useParams } from 'react-router'
import { FileDown, OctagonX } from 'lucide-react'
import { api, offensiveReportUrl } from '../api'
import AttackChain from '../components/AttackChain'
import AuditLogTable from '../components/AuditLogTable'
import Button from '../components/Button'
import OperatorField from '../components/OperatorField'
import PageHeader from '../components/PageHeader'
import Panel from '../components/Panel'
import RelativeTime from '../components/RelativeTime'
import { ErrorState, LoadingState } from '../components/States'
import StatusBadge from '../components/StatusBadge'
import { useAsync } from '../hooks/useAsync'
import { useOperator } from '../hooks/useOperator'
import { isOffensiveRunActive } from '../lib/labels'
import NotFoundPage from './NotFoundPage'
import './OffensiveRunPage.css'

// A run moves between states on human approval, so poll it closely while it is active.
const POLL_MS = 3_000

function hostOf(url: string): string {
  try {
    return new URL(url).host
  } catch {
    return url
  }
}

function OffensiveRunPage() {
  const runId = Number(useParams().runId)
  if (!Number.isInteger(runId)) return <NotFoundPage />
  return <OffensiveRunView runId={runId} />
}

function OffensiveRunView({ runId }: { runId: number }) {
  const { data, error, loading, reload } = useAsync(
    `offensive-run-${runId}`,
    async () => {
      const [run, audit] = await Promise.all([api.getOffensiveRun(runId), api.getAuditLog({ runId })])
      return { run, audit }
    },
    { pollInterval: ({ run }) => (isOffensiveRunActive(run.status) ? POLL_MS : null) },
  )
  const [operator, setOperator] = useOperator()
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<string>()

  async function act(action: () => Promise<unknown>) {
    setBusy(true)
    setActionError(undefined)
    try {
      await action()
      reload()
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Something went wrong. Try again.')
    } finally {
      setBusy(false)
    }
  }

  if (loading) return <LoadingState label="Loading offensive run" />
  if (!data) {
    return (
      <>
        <PageHeader title={`Offensive run #${runId}`} breadcrumbs={[{ label: 'Clients', to: '/' }]} />
        <Panel title="Could not load this run">
          <ErrorState error={error ?? new Error('Offensive run not found')} onRetry={reload} />
        </Panel>
      </>
    )
  }

  const { run, audit } = data
  const active = isOffensiveRunActive(run.status)
  const report = offensiveReportUrl(run.id)
  const successes = run.steps.filter((step) => step.success).length

  return (
    <>
      <PageHeader
        title={
          <>
            Offensive run against <span className="run-target mono">{hostOf(run.target_url)}</span>
          </>
        }
        breadcrumbs={[{ label: 'Clients', to: '/' }, { label: `Offensive run #${run.id}` }]}
        meta={
          <>
            <StatusBadge kind="offensive" status={run.status} />
            <span>
              Started by {run.started_by} <RelativeTime iso={run.created_at} />
            </span>
          </>
        }
        actions={
          !active &&
          run.status !== 'failed' &&
          report && (
            <a className="button button-primary" href={report} download>
              <FileDown size={16} strokeWidth={1.5} aria-hidden="true" />
              Download report
            </a>
          )
        }
      />

      {error && (
        <p className="run-warning" role="alert">
          Could not refresh this run: {error.message}
        </p>
      )}

      <div className="stat-grid">
        <div className="stat-panel">
          <div className="stat-label">Target</div>
          <div className="stat-value run-url mono">{run.target_url}</div>
        </div>
        <div className="stat-panel">
          <div className="stat-label">Steps run</div>
          <div className="stat-value">{run.steps.length}</div>
          <div className="stat-note">{successes} succeeded</div>
        </div>
        <div className="stat-panel">
          <div className="stat-label">Planned</div>
          <div className="stat-value">{run.plan.length}</div>
        </div>
      </div>

      {run.stopped_reason && (
        <p className="run-stopped" role="status">
          This run ended early: {run.stopped_reason}.
        </p>
      )}

      {active && (
        <Panel title="Controls" meta="Every action is attributed to the operator in the audit log.">
          <OperatorField operator={operator} onChange={setOperator} />
          {actionError && (
            <p className="field-error" role="alert">
              {actionError}
            </p>
          )}
          <div className="run-controls">
            <Button
              variant="ghost"
              className="button-danger"
              icon={<OctagonX size={16} strokeWidth={1.5} aria-hidden="true" />}
              onClick={() => act(() => api.stopOffensiveRun(run.id, operator.trim()))}
              disabled={busy || !operator.trim()}
              title={operator.trim() ? undefined : 'Enter an operator name first'}
            >
              Stop this run
            </Button>
          </div>
        </Panel>
      )}

      <Panel
        title="Attack chain"
        meta={active ? 'Approve each step to run it. Updates every few seconds.' : 'Every step the planner chose, in order.'}
      >
        <AttackChain
          run={run}
          approving={busy}
          canApprove={operator.trim().length > 0}
          onApprove={active ? (index) => act(() => api.approveStep(run.id, operator.trim(), index)) : undefined}
        />
      </Panel>

      <Panel title="Audit log" meta="Append-only record of this run (#107)." flush>
        <AuditLogTable entries={audit} />
      </Panel>
    </>
  )
}

export default OffensiveRunPage
