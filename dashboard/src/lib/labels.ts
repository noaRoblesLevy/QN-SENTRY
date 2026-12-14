import type { AuditAction, ModuleName, ModuleStatus, OffensiveRunStatus, ScanStatus, Severity } from '../types'

// Highest first: used for sorting and for the summary tiles
export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

// Same order as the worker runs them (data contract 10.4.1)
export const MODULES: ModuleName[] = ['attack_surface', 'metadata', 'phishing', 'breach']

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
}

export const MODULE_LABELS: Record<ModuleName, string> = {
  attack_surface: 'Attack surface',
  metadata: 'Document metadata',
  phishing: 'Phishing domains',
  breach: 'Employee breaches',
}

export const SCAN_STATUS_LABELS: Record<ScanStatus, string> = {
  queued: 'Queued',
  running: 'Running',
  completed: 'Completed',
  partial: 'Completed with errors',
  failed: 'Failed',
}

// A completed module with warnings keeps the status "completed" (#32); only the label differs
export const COMPLETED_WITH_WARNINGS = 'Completed with warnings'

export const MODULE_STATUS_LABELS: Record<ModuleStatus, string> = {
  pending: 'Waiting',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
}

export function severityRank(severity: Severity): number {
  return SEVERITIES.indexOf(severity)
}

export function isScanActive(status: ScanStatus): boolean {
  return status === 'queued' || status === 'running'
}

// An offensive run is active while it waits for approval, is queued, or runs (data contract,
// offensive); keep the dashboard polling and the controls live until it reaches a final state.
export const OFFENSIVE_STATUS_LABELS: Record<OffensiveRunStatus, string> = {
  awaiting_approval: 'Waiting for approval',
  queued: 'Queued',
  running: 'Running',
  completed: 'Completed',
  stopped: 'Stopped',
  failed: 'Failed',
}

export function isOffensiveRunActive(status: OffensiveRunStatus): boolean {
  return status === 'awaiting_approval' || status === 'queued' || status === 'running'
}

// A run has finished (not stopped or failed) when every step ran
export function isOffensiveRunFinal(status: OffensiveRunStatus): boolean {
  return !isOffensiveRunActive(status)
}

export const AUDIT_ACTION_LABELS: Record<AuditAction, string> = {
  lab_target_set: 'Lab target set',
  authorization_checked: 'Authorization checked',
  run_started: 'Run started',
  run_refused: 'Run refused',
  step_approved: 'Step approved',
  step_refused: 'Step refused',
  step_executed: 'Step executed',
  step_blocked: 'Step blocked',
  step_planned: 'Step planned',
  run_stopped: 'Run stopped',
  kill_switch: 'Kill switch',
  run_finished: 'Run finished',
}
