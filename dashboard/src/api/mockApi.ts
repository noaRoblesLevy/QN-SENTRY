import type {
  Address,
  AuditAction,
  AuditEntry,
  Authorization,
  Client,
  Domain,
  Finding,
  LastScan,
  ModuleName,
  ModuleRun,
  OffensiveRun,
  OffensiveRunStatus,
  OffensiveStep,
  PendingStep,
  PlannedStep,
  Risk,
  Scan,
  ScanStatus,
  ScanSummary,
} from '../types'
import { isOffensiveRunActive, isScanActive, MODULES } from '../lib/labels'
import { computeRisk, NO_RISK } from '../lib/risk'
import { ApiError, type Api } from './api'
import {
  failingModule,
  findingTemplates,
  mockAddresses,
  mockOffensiveCatalog,
  moduleWarnings,
  unverifiedDomain,
  mockClients,
  mockScanHistory,
  type StoredClient,
} from './mockData'

// An in-memory imitation of the backend. A scan waits in the queue briefly and
// then runs the four modules one after another, like the Celery worker will.
const QUEUE_MS = 2_000
const MODULE_MS = 5_000
const LATENCY_MS = 250

const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/

type StoredScan = {
  id: number
  domainId: number
  startedAt: number
  findings: Finding[]
}

const clients: StoredClient[] = structuredClone(mockClients)
const scans: StoredScan[] = []
let nextClientId = Math.max(...clients.map((c) => c.id)) + 1
let nextDomainId = Math.max(...clients.flatMap((c) => c.domains.map((d) => d.id))) + 1
let nextScanId = 1
let nextFindingId = 1

for (const { domainId, startedAgoMs } of mockScanHistory) {
  createScan(domainId, Date.now() - startedAgoMs)
}

function delay<T>(value: () => T): Promise<T> {
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      try {
        resolve(structuredClone(value()))
      } catch (error) {
        reject(error)
      }
    }, LATENCY_MS)
  })
}

function findDomain(domainId: number): Domain {
  const domain = clients.flatMap((c) => c.domains).find((d) => d.id === domainId)
  if (!domain) throw new ApiError(404, 'Domain not found')
  return domain
}

/** The addresses of the newest finished scan of a domain; none before the first scan */
function discoveredAddresses(domain: Domain): { ip: string; hosts: string[] }[] {
  const scanned = scans.some((s) => s.domainId === domain.id && !isScanActive(progress(s).status))
  return scanned ? mockAddresses(domain.name) : []
}

function addressesOf(domain: Domain): Address[] {
  const found = discoveredAddresses(domain)
  const known = new Set(found.map((a) => a.ip))
  return [
    ...found.map((a) => ({ ...a, approved: domain.port_scan_ips.includes(a.ip) })),
    ...domain.port_scan_ips.filter((ip) => !known.has(ip)).map((ip) => ({ ip, hosts: [], approved: true })),
  ]
}

function findScan(scanId: number): StoredScan {
  const scan = scans.find((s) => s.id === scanId)
  if (!scan) throw new ApiError(404, 'Scan not found')
  return scan
}

function createScan(domainId: number, startedAt: number): StoredScan {
  const domain = findDomain(domainId)
  const failing = failingModule(domain.name)
  const scan: StoredScan = {
    id: nextScanId++,
    domainId,
    startedAt,
    findings: findingTemplates(domain.name)
      .filter((f) => f.module !== failing?.module)
      .map((f) => ({ ...f, id: nextFindingId++, created_at: '' })),
  }
  scans.push(scan)
  return scan
}

/** Where a scan is now, computed from how long ago it started */
function progress(scan: StoredScan, now = Date.now()) {
  const domain = findDomain(scan.domainId)
  const failing = failingModule(domain.name)
  const elapsed = now - scan.startedAt
  const current = elapsed < QUEUE_MS ? -1 : Math.floor((elapsed - QUEUE_MS) / MODULE_MS)
  const finishedAt = (index: number) => new Date(scan.startedAt + QUEUE_MS + (index + 1) * MODULE_MS).toISOString()

  const warnings = moduleWarnings(domain.name)
  const modules: ModuleRun[] = MODULES.map((module, index) => {
    const fails = failing?.module === module
    const count = scan.findings.filter((f) => f.module === module).length
    if (index < current) {
      return fails
        ? { module, status: 'failed', finding_count: 0, error: failing.error, warnings: [] }
        : { module, status: 'completed', finding_count: count, error: null, warnings: warnings[module] ?? [] }
    }
    return { module, status: index === current ? 'running' : 'pending', finding_count: 0, error: null, warnings: [] }
  })

  let status: ScanStatus
  if (current < 0) status = 'queued'
  else if (current < MODULES.length) status = 'running'
  else status = modules.some((m) => m.status === 'failed') ? 'partial' : 'completed'

  const done = new Set<ModuleName>(modules.filter((m) => m.status === 'completed').map((m) => m.module))
  const findings = scan.findings
    .filter((f) => done.has(f.module))
    .map((f) => ({ ...f, created_at: finishedAt(MODULES.indexOf(f.module)) }))

  return { domain, status, modules, findings }
}

/** Risk of a scan (data contract 10.7): only completed and partial scans have a score */
function scanRisk(scan: StoredScan): Risk {
  const { status, findings, modules } = progress(scan)
  // Incomplete when a module failed or reported warnings: findings may have been missed
  const complete = status === 'completed' && modules.every((m) => m.warnings.length === 0)
  return status === 'completed' || status === 'partial'
    ? computeRisk(
        findings.map((f) => f.severity),
        complete,
      )
    : NO_RISK
}

function summary(scan: StoredScan): ScanSummary {
  return { id: scan.id, status: progress(scan).status, created_at: new Date(scan.startedAt).toISOString(), ...scanRisk(scan) }
}

/** The newest scan of any of the client's domains (#16); null before the first scan */
function lastScanOf(client: StoredClient): LastScan | null {
  const domainIds = new Set(client.domains.map((d) => d.id))
  const newest = scans.filter((s) => domainIds.has(s.domainId)).sort((a, b) => b.startedAt - a.startedAt)[0]
  if (!newest) return null
  const status = progress(newest).status
  const finished = isScanActive(status)
    ? null
    : new Date(newest.startedAt + QUEUE_MS + MODULES.length * MODULE_MS).toISOString()
  return {
    id: newest.id,
    domain_id: newest.domainId,
    status,
    created_at: new Date(newest.startedAt).toISOString(),
    finished_at: finished,
  }
}

/** 409 when one of the domains has a scan that is still running (like the backend) */
function refuseWhileScanning(domains: Domain[]): void {
  for (const domain of domains) {
    if (scans.some((s) => s.domainId === domain.id && isScanActive(progress(s).status))) {
      throw new ApiError(409, `A scan of ${domain.name} is still running. Wait until it has finished.`)
    }
  }
}

/** A client's risk is that of its riskiest domain, using each domain's newest scored scan */
function withRisk(client: StoredClient): Client {
  const latest = client.domains.map((domain) =>
    scans
      .filter((s) => s.domainId === domain.id)
      .sort((a, b) => b.startedAt - a.startedAt)
      .map(scanRisk)
      .find((risk) => risk.risk_score !== null),
  )
  const scored = latest.filter((risk): risk is Risk => risk !== undefined)
  const worst = [...scored].sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0))[0]
  const last_scan = lastScanOf(client)
  if (!worst) return { ...client, ...NO_RISK, last_scan }
  // Incomplete when any domain's latest scan is (data contract 10.7)
  return { ...client, ...worst, risk_complete: scored.every((risk) => risk.risk_complete), last_scan }
}

// ---------- Offensive phase (#100, #101, #107) ----------
// A faithful imitation of the worker flow: a run waits for a human to approve each step, the
// approved step runs for a moment (STEP_MS), its result is stored, then the planner picks the
// next step until the chain ends. Every action is written to the audit log (#107).
const STEP_MS = 3_000

type StoredRun = {
  id: number
  domainId: number
  targetUrl: string
  startedBy: string
  createdAt: number
  confirmedAt: number
  startedAt: number | null
  finishedAt: number | null
  status: OffensiveRunStatus
  // Grows one entry at a time as the planner chooses the next step
  plan: PlannedStep[]
  steps: OffensiveStep[]
  approvedBy: string | null
  // When the pending step was approved; drives the running -> executed transition
  approvedAt: number | null
  killRequestedAt: number | null
  stoppedReason: string | null
}

const runs: StoredRun[] = []
const auditEntries: AuditEntry[] = []
let nextRunId = 1
let nextAuditId = 1

function plannedFrom(index: number): PlannedStep {
  const entry = mockOffensiveCatalog[index]
  return { name: entry.name, technique: entry.technique, justification: entry.justification, planner: 'rules' }
}

function audit(
  action: AuditAction,
  operator: string,
  fields: { run?: StoredRun; domain?: Domain; technique?: string; result: string; detail: string },
): void {
  const domain = fields.domain ?? (fields.run ? findDomain(fields.run.domainId) : undefined)
  auditEntries.push({
    id: nextAuditId++,
    created_at: new Date().toISOString(),
    action,
    operator,
    domain_id: domain?.id ?? null,
    domain_name: domain?.name ?? null,
    run_id: fields.run?.id ?? null,
    target: fields.run?.targetUrl ?? domain?.lab_url ?? null,
    technique: fields.technique ?? null,
    result: fields.result,
    detail: fields.detail,
  })
}

/** Where the lab's attackable app may answer (mirror of qnsentry/offensive/scope.py): the
 * domain itself, a subdomain of it, or a loopback address. */
function labUrlAllowed(domainName: string, url: string): boolean {
  let host: string
  try {
    host = new URL(url).hostname.toLowerCase()
  } catch {
    return false
  }
  if (host === '127.0.0.1' || host === 'localhost' || host === '::1') return true
  return host === domainName || host.endsWith(`.${domainName}`)
}

/** The gate's verdict for a domain now (mirror of qnsentry/offensive/authorization.py) */
function offensiveVerdict(domain: Domain, confirmed: boolean): Authorization {
  if (!domain.lab_target) return { authorized: false, reason: 'This domain is not marked as a lab target.' }
  if (!domain.permission_confirmed) return { authorized: false, reason: 'Permission for this domain is not confirmed.' }
  if (!domain.verified) return { authorized: false, reason: `Ownership of ${domain.name} is not verified.` }
  if (!confirmed) return { authorized: false, reason: 'You must confirm you are authorized to attack this target.' }
  return { authorized: true, reason: '' }
}

/** Advance a run in time: execute an approved step once STEP_MS has passed, then plan the next
 * one (or finish). Called at the start of every read and action, like the real worker runs. */
function materialize(run: StoredRun, now = Date.now()): void {
  if (run.status !== 'running' || run.approvedAt === null || now - run.approvedAt < STEP_MS) return

  const index = run.steps.length
  const entry = mockOffensiveCatalog[index]
  run.steps.push({
    step: entry.name,
    technique: entry.technique,
    success: entry.success,
    evidence: entry.evidence,
    detail: entry.detail,
    created_at: new Date(run.approvedAt + STEP_MS).toISOString(),
  })
  audit(entry.success ? 'step_executed' : 'step_blocked', run.approvedBy ?? run.startedBy, {
    run,
    technique: entry.technique,
    result: entry.success ? 'success' : 'failed',
    detail: entry.evidence,
  })
  run.approvedAt = null
  run.approvedBy = null

  // The kill switch pressed during the step makes this step the last one
  if (run.killRequestedAt !== null) {
    run.status = 'stopped'
    run.stoppedReason = run.stoppedReason ?? 'kill switch'
    run.finishedAt = now
    audit('run_finished', run.startedBy, { run, result: 'stopped', detail: run.stoppedReason })
    return
  }

  const nextIndex = index + 1
  if (nextIndex < mockOffensiveCatalog.length) {
    run.plan.push(plannedFrom(nextIndex))
    run.status = 'awaiting_approval'
    audit('step_planned', run.startedBy, {
      run,
      technique: mockOffensiveCatalog[nextIndex].technique,
      result: 'planned',
      detail: mockOffensiveCatalog[nextIndex].justification,
    })
  } else {
    run.status = 'completed'
    run.finishedAt = now
    audit('run_finished', run.startedBy, { run, result: 'completed', detail: 'every step ran' })
  }
}

function pendingStep(run: StoredRun): PendingStep | null {
  if (run.status !== 'awaiting_approval') return null
  const index = run.steps.length
  return { ...run.plan[index], index }
}

function toRun(run: StoredRun): OffensiveRun {
  return {
    id: run.id,
    domain_id: run.domainId,
    status: run.status,
    target_url: run.targetUrl,
    confirmed_at: new Date(run.confirmedAt).toISOString(),
    kill_requested_at: run.killRequestedAt === null ? null : new Date(run.killRequestedAt).toISOString(),
    stopped_reason: run.stoppedReason,
    created_at: new Date(run.createdAt).toISOString(),
    started_at: run.startedAt === null ? null : new Date(run.startedAt).toISOString(),
    finished_at: run.finishedAt === null ? null : new Date(run.finishedAt).toISOString(),
    started_by: run.startedBy,
    approved_by: run.approvedBy,
    plan: run.plan,
    pending_step: pendingStep(run),
    steps: run.steps,
  }
}

function findRun(runId: number): StoredRun {
  const run = runs.find((r) => r.id === runId)
  if (!run) throw new ApiError(404, 'Offensive run not found')
  materialize(run)
  return run
}

/** Stop a run before its next step (mirror of request_stop); true when it was active */
function requestStop(run: StoredRun, now: number, operator: string, detail: string): boolean {
  if (!isOffensiveRunActive(run.status)) return false
  if (run.killRequestedAt === null) run.killRequestedAt = now
  if (run.status === 'awaiting_approval' || run.status === 'queued') {
    run.status = 'stopped'
    run.stoppedReason = run.stoppedReason ?? detail
    run.finishedAt = now
  }
  audit('run_stopped', operator, { run, result: 'stopped', detail })
  return true
}

export const mockApi: Api = {
  listClients: () => delay(() => clients.map(withRisk)),

  getClient: (clientId) =>
    delay(() => {
      const client = clients.find((c) => c.id === clientId)
      if (!client) throw new ApiError(404, 'Client not found')
      return {
        ...withRisk(client),
        domains: client.domains.map((domain) => ({
          ...domain,
          scans: scans
            .filter((s) => s.domainId === domain.id)
            .sort((a, b) => b.startedAt - a.startedAt)
            .map(summary),
        })),
      }
    }),

  createClient: (name) =>
    delay(() => {
      const trimmed = name.trim()
      if (!trimmed) throw new ApiError(422, 'Enter a client name.')
      if (clients.some((c) => c.name.toLowerCase() === trimmed.toLowerCase())) {
        throw new ApiError(409, `A client named ${trimmed} already exists.`)
      }
      const client: StoredClient = { id: nextClientId++, name: trimmed, domains: [] }
      clients.push(client)
      return withRisk(client)
    }),

  renameClient: (clientId, name) =>
    delay(() => {
      const client = clients.find((c) => c.id === clientId)
      if (!client) throw new ApiError(404, 'Client not found')
      const trimmed = name.trim()
      if (!trimmed) throw new ApiError(422, 'Enter a client name.')
      client.name = trimmed
      return withRisk(client)
    }),

  deleteClient: (clientId) =>
    delay(() => {
      const index = clients.findIndex((c) => c.id === clientId)
      if (index === -1) throw new ApiError(404, 'Client not found')
      refuseWhileScanning(clients[index].domains)
      const [removed] = clients.splice(index, 1)
      const domainIds = new Set(removed.domains.map((d) => d.id))
      for (let i = scans.length - 1; i >= 0; i--) {
        if (domainIds.has(scans[i].domainId)) scans.splice(i, 1)
      }
    }),

  deleteDomain: (domainId) =>
    delay(() => {
      const client = clients.find((c) => c.domains.some((d) => d.id === domainId))
      const domain = client?.domains.find((d) => d.id === domainId)
      if (!client || !domain) throw new ApiError(404, 'Domain not found')
      refuseWhileScanning([domain])
      client.domains = client.domains.filter((d) => d.id !== domainId)
      for (let i = scans.length - 1; i >= 0; i--) {
        if (scans[i].domainId === domainId) scans.splice(i, 1)
      }
    }),

  addDomain: (clientId, name, permissionConfirmed) =>
    delay(() => {
      const client = clients.find((c) => c.id === clientId)
      if (!client) throw new ApiError(404, 'Client not found')
      if (!permissionConfirmed) {
        throw new ApiError(422, 'Confirm that you own this domain or have written permission to scan it.')
      }
      const domainName = name.trim().toLowerCase()
      if (!DOMAIN_RE.test(domainName)) {
        throw new ApiError(422, 'Enter a domain name like example.be, without https:// or a path.')
      }
      if (clients.some((c) => c.domains.some((d) => d.name === domainName))) {
        throw new ApiError(409, `${domainName} is already added.`)
      }
      const domain: Domain = { id: nextDomainId++, name: domainName, ...unverifiedDomain(domainName) }
      client.domains.push(domain)
      return domain
    }),

  confirmPermission: (domainId) =>
    delay(() => {
      const domain = findDomain(domainId)
      domain.permission_confirmed = true
      return domain
    }),

  // The mock cannot look up DNS: verification always succeeds
  verifyDomain: (domainId) =>
    delay(() => {
      const domain = findDomain(domainId)
      domain.verified = true
      return domain
    }),

  getAddresses: (domainId) => delay(() => addressesOf(findDomain(domainId))),

  setPortScanAddresses: (domainId, ips) =>
    delay(() => {
      const domain = findDomain(domainId)
      if (!domain.verified) {
        throw new ApiError(403, `Verify that you control ${domain.name} before approving addresses for a port scan.`)
      }
      const found = new Set(discoveredAddresses(domain).map((a) => a.ip))
      // Like the API: an approved address may be kept after the hosts moved, but not added again
      const unknown = ips.find((ip) => !found.has(ip) && !domain.port_scan_ips.includes(ip))
      if (unknown) throw new ApiError(422, `${unknown} was not found for ${domain.name} in the latest scan.`)
      domain.port_scan_ips = [...new Set(ips)]
      return addressesOf(domain)
    }),

  startScan: (domainId) =>
    delay(() => {
      const domain = findDomain(domainId)
      if (!domain.permission_confirmed) {
        throw new ApiError(403, 'Confirm that you own this domain or have written permission to scan it before scanning.')
      }
      if (!domain.verified) {
        throw new ApiError(403, `Verify that you control ${domain.name} first: add the TXT record ${domain.verification_record} to its DNS and click Verify.`)
      }
      const active = scans.find((s) => s.domainId === domainId && ['queued', 'running'].includes(progress(s).status))
      if (active) throw new ApiError(409, 'A scan is already running for this domain.')
      return summary(createScan(domainId, Date.now()))
    }),

  getScan: (scanId) =>
    delay((): Scan => {
      const scan = findScan(scanId)
      const { domain, status, modules } = progress(scan)
      return {
        id: scan.id,
        domain: domain.name,
        status,
        created_at: new Date(scan.startedAt).toISOString(),
        modules,
        ...scanRisk(scan),
      }
    }),

  getFindings: (scanId) => delay(() => progress(findScan(scanId)).findings),

  setLabTarget: (domainId, operator, labTarget, labUrl) =>
    delay(() => {
      const domain = findDomain(domainId)
      if (labTarget && labUrl !== null && !labUrlAllowed(domain.name, labUrl)) {
        const message = `${labUrl} is not part of the lab ${domain.name}, so it may not be attacked.`
        audit('lab_target_set', operator, { domain, result: 'refused', detail: message })
        throw new ApiError(422, message)
      }
      domain.lab_target = labTarget
      domain.lab_url = labTarget ? labUrl : null
      audit('lab_target_set', operator, {
        domain,
        result: labTarget ? 'marked' : 'unmarked',
        detail: domain.lab_url ? `lab URL ${domain.lab_url}` : '',
      })
      return domain
    }),

  authorizeOffensive: (domainId, operator, confirmed) =>
    delay(() => {
      const domain = findDomain(domainId)
      const verdict = offensiveVerdict(domain, confirmed)
      audit('authorization_checked', operator, {
        domain,
        result: verdict.authorized ? 'allowed' : 'refused',
        detail: verdict.reason,
      })
      return verdict
    }),

  startOffensiveRun: (domainId, operator, confirmed) =>
    delay(() => {
      const domain = findDomain(domainId)
      const verdict = offensiveVerdict(domain, confirmed)
      if (!verdict.authorized) {
        audit('run_refused', operator, { domain, result: 'refused', detail: verdict.reason })
        throw new ApiError(403, verdict.reason)
      }
      if (!domain.lab_url) {
        const message = 'Set the lab URL of this lab target before starting a run.'
        audit('run_refused', operator, { domain, result: 'refused', detail: message })
        throw new ApiError(409, message)
      }
      const active = runs.find((r) => {
        if (r.domainId !== domainId) return false
        materialize(r)
        return isOffensiveRunActive(r.status)
      })
      if (active) {
        const message = 'An offensive run is already active for this domain. Stop it first.'
        audit('run_refused', operator, { domain, result: 'refused', detail: message })
        throw new ApiError(409, message)
      }
      const now = Date.now()
      const run: StoredRun = {
        id: nextRunId++,
        domainId,
        targetUrl: domain.lab_url,
        startedBy: operator,
        createdAt: now,
        confirmedAt: now,
        startedAt: null,
        finishedAt: null,
        status: 'awaiting_approval',
        plan: [plannedFrom(0)],
        steps: [],
        approvedBy: null,
        approvedAt: null,
        killRequestedAt: null,
        stoppedReason: null,
      }
      runs.push(run)
      audit('run_started', operator, {
        run,
        result: 'allowed',
        detail: 'the planner chooses each step; each waits for approval',
      })
      audit('step_planned', operator, {
        run,
        technique: mockOffensiveCatalog[0].technique,
        result: 'planned',
        detail: mockOffensiveCatalog[0].justification,
      })
      return toRun(run)
    }),

  listOffensiveRuns: (domainId) =>
    delay(() => {
      findDomain(domainId)
      return runs
        .filter((r) => r.domainId === domainId)
        .sort((a, b) => b.createdAt - a.createdAt)
        .map((r) => {
          materialize(r)
          return toRun(r)
        })
    }),

  getOffensiveRun: (runId) => delay(() => toRun(findRun(runId))),

  approveStep: (runId, operator, step) =>
    delay(() => {
      const run = findRun(runId)
      const pending = pendingStep(run)
      if (pending === null) {
        const message = `The run is ${run.status}, not waiting for an approval.`
        audit('step_refused', operator, { run, result: 'refused', detail: message })
        throw new ApiError(409, message)
      }
      if (step !== pending.index) {
        const message = `Step ${step} is not the step that waits for approval (step ${pending.index}).`
        audit('step_refused', operator, { run, result: 'refused', detail: message })
        throw new ApiError(409, message)
      }
      const now = Date.now()
      run.status = 'running'
      run.approvedBy = operator
      run.approvedAt = now
      if (run.startedAt === null) run.startedAt = now
      audit('step_approved', operator, {
        run,
        technique: pending.technique,
        result: 'allowed',
        detail: `step ${pending.index}: ${pending.name}`,
      })
      return toRun(run)
    }),

  stopOffensiveRun: (runId, operator) =>
    delay(() => {
      const run = findRun(runId)
      requestStop(run, Date.now(), operator, 'stopped by the operator')
      return toRun(run)
    }),

  killSwitch: (operator) =>
    delay(() => {
      const now = Date.now()
      let stopped = 0
      for (const run of runs) {
        materialize(run)
        if (requestStop(run, now, operator, 'kill switch')) stopped++
      }
      audit('kill_switch', operator, { result: 'stopped', detail: `${stopped} run(s) stopped` })
      return { stopped }
    }),

  getAuditLog: (filter) =>
    delay(() => {
      for (const run of runs) materialize(run)
      return auditEntries
        .filter((e) => filter?.domainId === undefined || e.domain_id === filter.domainId)
        .filter((e) => filter?.runId === undefined || e.run_id === filter.runId)
        .slice()
        .reverse()
    }),
}
