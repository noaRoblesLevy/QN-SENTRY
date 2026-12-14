import { ApiError, type Api } from './api'

// In development Vite forwards /api to the backend (see vite.config.ts);
// in Docker, nginx does the same (see nginx.conf.template).
const BASE_URL = import.meta.env.VITE_API_URL ?? ''

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`${BASE_URL}${path}`, {
      ...init,
      headers: { 'Content-Type': 'application/json', ...init?.headers },
    })
  } catch {
    throw new ApiError(0, 'Could not reach the QN-SENTRY API. Check that the backend is running.')
  }

  if (!response.ok) {
    throw new ApiError(response.status, await errorMessage(response))
  }
  return (await response.json()) as T
}

// FastAPI returns errors as {"detail": "..."}; fall back to the status text
async function errorMessage(response: Response): Promise<string> {
  try {
    const body = await response.json()
    if (typeof body?.detail === 'string') return body.detail
  } catch {
    // Not JSON
  }
  return `Request failed: ${response.status} ${response.statusText}`
}

function put<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, { method: 'PUT', body: JSON.stringify(body) })
}

function post<T>(path: string, body?: unknown): Promise<T> {
  return request<T>(path, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) })
}

function patch<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, { method: 'PATCH', body: JSON.stringify(body) })
}

/** DELETE returns 204 No Content, so there is no body to parse (unlike request). */
async function del(path: string): Promise<void> {
  let response: Response
  try {
    response = await fetch(`${BASE_URL}${path}`, { method: 'DELETE' })
  } catch {
    throw new ApiError(0, 'Could not reach the QN-SENTRY API. Check that the backend is running.')
  }
  if (!response.ok) {
    throw new ApiError(response.status, await errorMessage(response))
  }
}

/** Direct link to the PDF report of a finished scan (downloaded by the browser, not fetched) */
export function reportUrl(scanId: number): string {
  return `${BASE_URL}/api/scans/${scanId}/report.pdf`
}

/** Direct link to the PDF report of a finished offensive run (#106) */
export function offensiveReportUrl(runId: number): string {
  return `${BASE_URL}/api/offensive/runs/${runId}/report.pdf`
}

export const httpApi: Api = {
  listClients: () => request('/api/clients'),
  getClient: (clientId) => request(`/api/clients/${clientId}`),
  createClient: (name) => post('/api/clients', { name }),
  renameClient: (clientId, name) => patch(`/api/clients/${clientId}`, { name }),
  deleteClient: (clientId) => del(`/api/clients/${clientId}`),
  deleteDomain: (domainId) => del(`/api/domains/${domainId}`),
  addDomain: (clientId, name, permissionConfirmed) =>
    post(`/api/clients/${clientId}/domains`, { name, permission_confirmed: permissionConfirmed }),
  confirmPermission: (domainId) => post(`/api/domains/${domainId}/permission`),
  verifyDomain: (domainId) => post(`/api/domains/${domainId}/verify`),
  getAddresses: (domainId) => request(`/api/domains/${domainId}/addresses`),
  setPortScanAddresses: (domainId, ips) => put(`/api/domains/${domainId}/port-scan`, { ips }),
  startScan: (domainId) => post(`/api/domains/${domainId}/scans`),
  getScan: (scanId) => request(`/api/scans/${scanId}`),
  getFindings: (scanId) => request(`/api/scans/${scanId}/findings`),

  setLabTarget: (domainId, operator, labTarget, labUrl) =>
    put(`/api/domains/${domainId}/lab-target`, { operator, lab_target: labTarget, lab_url: labUrl }),
  authorizeOffensive: (domainId, operator, confirmed) =>
    post(`/api/domains/${domainId}/offensive/authorize`, { operator, confirmed }),
  startOffensiveRun: (domainId, operator, confirmed) =>
    post(`/api/domains/${domainId}/offensive/runs`, { operator, confirmed }),
  listOffensiveRuns: (domainId) => request(`/api/domains/${domainId}/offensive/runs`),
  getOffensiveRun: (runId) => request(`/api/offensive/runs/${runId}`),
  approveStep: (runId, operator, step) => post(`/api/offensive/runs/${runId}/approve`, { operator, step }),
  stopOffensiveRun: (runId, operator) => post(`/api/offensive/runs/${runId}/stop`, { operator }),
  killSwitch: (operator) => post('/api/offensive/kill', { operator }),
  getAuditLog: (filter) => {
    const params = new URLSearchParams()
    if (filter?.domainId !== undefined) params.set('domain_id', String(filter.domainId))
    if (filter?.runId !== undefined) params.set('run_id', String(filter.runId))
    const query = params.toString()
    return request(`/api/offensive/audit${query ? `?${query}` : ''}`)
  },
}
