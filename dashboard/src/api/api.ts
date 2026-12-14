import type {
  Address,
  AuditEntry,
  Authorization,
  Client,
  Domain,
  Finding,
  OffensiveRun,
  Scan,
  ScanSummary,
} from '../types'

/** Everything the dashboard asks the backend (data contract 10.5). */
export type Api = {
  listClients(): Promise<Client[]>
  getClient(clientId: number): Promise<Client>
  createClient(name: string): Promise<Client>
  /** Rename a client; same rules as creating one (#16) */
  renameClient(clientId: number, name: string): Promise<Client>
  /** Delete a client with all its domains, scans and findings (#16, GDPR art. 17) */
  deleteClient(clientId: number): Promise<void>
  /** Delete a domain with its scans, findings and port scan approvals (#16) */
  deleteDomain(domainId: number): Promise<void>
  /** permissionConfirmed: the user confirmed they own the domain or may scan it (#3) */
  addDomain(clientId: number, name: string, permissionConfirmed: boolean): Promise<Domain>
  confirmPermission(domainId: number): Promise<Domain>
  /** Looks up the TXT record; fails with the reason when it is not there (#48) */
  verifyDomain(domainId: number): Promise<Domain>
  /** The addresses the latest scan found for the domain, and which may get a port scan (#81) */
  getAddresses(domainId: number): Promise<Address[]>
  /** Replaces the addresses that may get a port scan; [] clears them */
  setPortScanAddresses(domainId: number, ips: string[]): Promise<Address[]>
  startScan(domainId: number): Promise<ScanSummary>
  getScan(scanId: number): Promise<Scan>
  getFindings(scanId: number): Promise<Finding[]>

  // ---------- Offensive phase (#100, #101, #107) ----------
  // Every offensive action carries the operator's name for the audit log (#107).

  /** Mark the domain as a lab target we may actively attack, or unmark it (#100). labUrl is
   * where the lab's attackable app answers; it is cleared when labTarget is false. */
  setLabTarget(domainId: number, operator: string, labTarget: boolean, labUrl: string | null): Promise<Domain>
  /** Ask the gate whether the domain may be attacked right now; every answer is audited (#100) */
  authorizeOffensive(domainId: number, operator: string, confirmed: boolean): Promise<Authorization>
  /** Start an offensive run; only with the human confirmation, 403 with the gate's reason
   * when it is refused, 409 when a run is already active (#101) */
  startOffensiveRun(domainId: number, operator: string, confirmed: boolean): Promise<OffensiveRun>
  /** A domain's offensive runs, newest first */
  listOffensiveRuns(domainId: number): Promise<OffensiveRun[]>
  getOffensiveRun(runId: number): Promise<OffensiveRun>
  /** Approve the run's next step (its index), which is then queued for the worker (#107) */
  approveStep(runId: number, operator: string, step: number): Promise<OffensiveRun>
  /** Stop one run before its next step */
  stopOffensiveRun(runId: number, operator: string): Promise<OffensiveRun>
  /** The global kill switch: stop every active offensive run; returns how many were stopped */
  killSwitch(operator: string): Promise<{ stopped: number }>
  /** The offensive audit log, newest first, optionally for one domain or one run (#107) */
  getAuditLog(filter?: { domainId?: number; runId?: number }): Promise<AuditEntry[]>
}

export class ApiError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}
