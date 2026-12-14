// Types follow the data contract in docs/project/10-data-contract.md

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'

export type ModuleName = 'attack_surface' | 'metadata' | 'phishing' | 'breach'

export type ScanStatus = 'queued' | 'running' | 'completed' | 'partial' | 'failed'

export type ModuleStatus = 'pending' | 'running' | 'completed' | 'failed'

// Risk score (data contract 10.7): null while a scan runs, when it failed, or without scans
export type RiskLevel = 'low' | 'moderate' | 'high' | 'very_high'

export type Risk = {
  risk_score: number | null
  risk_level: RiskLevel | null
  // false when the score comes from a partial scan (a module failed)
  risk_complete: boolean | null
}

export type ScanSummary = Risk & {
  // Version of the scoring method (#59); only sent for scans, not for clients
  risk_method?: number | null
  id: number
  status: ScanStatus
  created_at: string
}

export type Domain = {
  id: number
  name: string
  // A scan needs both (#3, #48)
  permission_confirmed: boolean
  verified: boolean
  // The TXT record that proves ownership, e.g. "qn-sentry-verify=3f9a..."
  verification_record: string
  // Addresses the user confirmed may get a port scan (#81)
  port_scan_ips: string[]
  // A lab target we own and may actively attack (#100); false for every production client
  lab_target: boolean
  // Where an offensive run attacks the lab (#101); null unless lab_target
  lab_url: string | null
  // Only included by GET /api/clients/{id}, newest first
  scans?: ScanSummary[]
}

/** The newest scan of any of a client's domains, for the client overview (#16) */
export type LastScan = {
  id: number
  domain_id: number
  status: ScanStatus
  created_at: string
  finished_at: string | null
}

export type Client = Risk & {
  id: number
  name: string
  domains: Domain[]
  // Null when none of its domains was scanned yet (#16)
  last_scan?: LastScan | null
}

export type ModuleRun = {
  module: ModuleName
  status: ModuleStatus
  finding_count: number
  error: string | null
  // Problems that did not stop the module, one readable sentence each; [] when there are none
  // (data contract, open question 4 of #32). The status stays "completed".
  warnings: string[]
}

export type Scan = Risk & {
  risk_method?: number | null
  id: number
  domain: string
  status: ScanStatus
  created_at: string
  modules: ModuleRun[]
}

export type Finding = {
  id: number
  module: ModuleName
  type: string
  title: string
  description: string
  severity: Severity
  asset: string
  details: Record<string, unknown>
  created_at: string
}

/** An address of a domain's hosts, and whether it may get a port scan (#81) */
export type Address = {
  ip: string
  // Host names that resolved to it in the latest scan; [] for an approved address the
  // latest scan did not see anymore
  hosts: string[]
  approved: boolean
}

// ---------- Offensive phase (#100, #101, #103, #106, #107) ----------

// awaiting_approval and queued and running are active; the rest are final (data contract,
// offensive). A stopped run was ended early by the kill switch, the gate, or an unreachable
// target; a failed run broke itself (a failed step is a normal result, not this).
export type OffensiveRunStatus =
  | 'awaiting_approval'
  | 'queued'
  | 'running'
  | 'completed'
  | 'stopped'
  | 'failed'

/** The gate's verdict (#100): whether a domain may be actively attacked right now */
export type Authorization = {
  authorized: boolean
  // Empty when authorized; the refusal message otherwise
  reason: string
}

/** A step the planner chose for the run, in order (#103) */
export type PlannedStep = {
  name: string
  // MITRE ATT&CK technique id, e.g. "T1190"
  technique: string
  // Why the planner chose this step, and which planner: "rules" or "ollama:<model>". Empty
  // for runs from before the planner existed.
  justification: string
  planner: string
}

/** The step that waits for a human approval; its index is sent back with the approval (#107) */
export type PendingStep = PlannedStep & {
  index: number
}

/** A step the run has executed, with its result (#102) */
export type OffensiveStep = {
  step: string
  technique: string
  success: boolean
  evidence: string
  // Structured result of the step (e.g. the recovered flag); shape depends on the step
  detail: Record<string, unknown>
  created_at: string
}

export type OffensiveRun = {
  id: number
  domain_id: number
  status: OffensiveRunStatus
  target_url: string
  confirmed_at: string
  kill_requested_at: string | null
  // Why the run ended early; null when it completed or still runs
  stopped_reason: string | null
  created_at: string
  started_at: string | null
  finished_at: string | null
  started_by: string
  // Who approved the step that runs now; null while the run waits or has ended
  approved_by: string | null
  // Every step the run will execute, in order, as shown to the operator
  plan: PlannedStep[]
  // The step that waits for approval; null unless status is awaiting_approval
  pending_step: PendingStep | null
  steps: OffensiveStep[]
}

/** One entry of the append-only offensive audit log (#107) */
export type AuditAction =
  | 'lab_target_set'
  | 'authorization_checked'
  | 'run_started'
  | 'run_refused'
  | 'step_approved'
  | 'step_refused'
  | 'step_executed'
  | 'step_blocked'
  | 'step_planned'
  | 'run_stopped'
  | 'kill_switch'
  | 'run_finished'

export type AuditEntry = {
  id: number
  created_at: string
  action: AuditAction
  operator: string
  domain_id: number | null
  domain_name: string | null
  run_id: number | null
  target: string | null
  technique: string | null
  result: string
  detail: string
}
