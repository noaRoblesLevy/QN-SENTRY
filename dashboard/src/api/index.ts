import type { Api } from './api'
import { httpApi, offensiveReportUrl as httpOffensiveReportUrl, reportUrl as httpReportUrl } from './httpApi'
import { mockApi } from './mockApi'

// The mock API is used until the backend exists. Set VITE_USE_MOCK_API=false
// (in dashboard/.env.local or as a Docker build argument) to use the real API.
export const usingMockApi = import.meta.env.VITE_USE_MOCK_API !== 'false'

export const api: Api = usingMockApi ? mockApi : httpApi

/** Link to the PDF report, or null with demo data: the mock API cannot generate PDFs */
export function reportUrl(scanId: number): string | null {
  return usingMockApi ? null : httpReportUrl(scanId)
}

/** Link to the offensive PDF report, or null with demo data (no real PDF without a backend) */
export function offensiveReportUrl(runId: number): string | null {
  return usingMockApi ? null : httpOffensiveReportUrl(runId)
}

export { ApiError } from './api'
