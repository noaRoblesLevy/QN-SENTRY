import { CircleCheck, CircleX, ShieldAlert } from 'lucide-react'
import type { OffensiveRun } from '../types'
import { KILL_CHAIN, technique } from '../lib/attack'
import Button from './Button'
import Spinner from './Spinner'
import './AttackChain.css'

type AttackChainProps = {
  run: OffensiveRun
  /** Approve the pending step (its index); omitted when the viewer cannot act */
  onApprove?: (index: number) => void
  approving: boolean
  /** False while the operator name is empty: a step may not be approved anonymously (#107) */
  canApprove: boolean
}

type StepState = 'done-success' | 'done-failed' | 'running' | 'pending' | 'planned'

/** The cyber kill chain strip: which of the seven stages the run has reached so far (#106). */
function KillChainStrip({ reached }: { reached: Set<string> }) {
  return (
    <ol className="kill-chain" aria-label="Cyber kill chain">
      {KILL_CHAIN.map((stage) => (
        <li key={stage} className={reached.has(stage) ? 'kill-chain-stage reached' : 'kill-chain-stage'}>
          <span className="kill-chain-dot" aria-hidden="true" />
          {stage}
        </li>
      ))}
    </ol>
  )
}

/** The recovered flag or other named loot in a step's result, if any. */
function stepLoot(detail: Record<string, unknown>): string | null {
  const flag = detail.flag
  return typeof flag === 'string' ? flag : null
}

function AttackChain({ run, onApprove, approving, canApprove }: AttackChainProps) {
  const executedCount = run.steps.length
  const reached = new Set(run.steps.map((step) => technique(step.technique).killChain))

  function stateOf(index: number): StepState {
    const executed = run.steps[index]
    if (executed) return executed.success ? 'done-success' : 'done-failed'
    if (index !== executedCount) return 'planned'
    if (run.status === 'awaiting_approval') return 'pending'
    if (run.status === 'queued' || run.status === 'running') return 'running'
    return 'planned'
  }

  return (
    <div className="attack-chain">
      <KillChainStrip reached={reached} />

      <ol className="chain-steps">
        {run.plan.map((planned, index) => {
          const state = stateOf(index)
          const executed = run.steps[index]
          const info = technique(planned.technique)
          const loot = executed ? stepLoot(executed.detail) : null
          return (
            <li key={index} className={`chain-step chain-step-${state}`}>
              <div className="chain-step-marker" aria-hidden="true">
                {state === 'done-success' && <CircleCheck size={18} strokeWidth={1.5} />}
                {state === 'done-failed' && <CircleX size={18} strokeWidth={1.5} />}
                {state === 'running' && <Spinner />}
                {(state === 'pending' || state === 'planned') && <span className="chain-step-number">{index + 1}</span>}
              </div>
              <div className="chain-step-body">
                <div className="chain-step-head">
                  <h3 className="chain-step-name">{planned.name}</h3>
                  <span className="technique-chip mono" title={`${info.tactic} - ${info.killChain}`}>
                    {info.id} {info.name}
                  </span>
                </div>
                <p className="chain-step-tactic">
                  ATT&CK tactic: {info.tactic} · Kill chain: {info.killChain}
                </p>

                {planned.justification && (
                  <p className="chain-step-reason">
                    <span className="muted">Why ({planned.planner || 'planner'}):</span> {planned.justification}
                  </p>
                )}

                {executed ? (
                  <p className={executed.success ? 'chain-step-evidence success' : 'chain-step-evidence failed'}>
                    {executed.evidence}
                  </p>
                ) : state === 'pending' ? (
                  <div className="chain-step-approval">
                    <p className="muted">This step is waiting for your approval. Nothing is sent until you approve it.</p>
                    {onApprove && (
                      <Button
                        variant="primary"
                        onClick={() => onApprove(index)}
                        disabled={approving || !canApprove}
                        title={canApprove ? undefined : 'Enter an operator name first'}
                      >
                        {approving ? 'Approving...' : 'Approve this step'}
                      </Button>
                    )}
                  </div>
                ) : state === 'running' ? (
                  <p className="muted">Running against the target...</p>
                ) : null}

                {loot && (
                  <p className="chain-step-loot mono">
                    <ShieldAlert size={14} strokeWidth={1.5} aria-hidden="true" /> {loot}
                  </p>
                )}

                <p className="chain-step-remediation">
                  <span className="muted">Remediation:</span> {info.remediation}
                </p>
              </div>
            </li>
          )
        })}
      </ol>
    </div>
  )
}

export default AttackChain
