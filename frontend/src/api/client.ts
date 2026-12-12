import type {
  AnalysisResult,
  UploadResponse,
  ThreatAlert,
  AttackChain,
  GraphData,
  ReportResponse,
  ChatResponse,
  HealthResponse,
} from '../types'

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let message = `HTTP ${res.status}`
    try {
      const body = await res.json()
      message = body.detail ?? body.message ?? message
    } catch {
      // ignore parse errors
    }
    throw new Error(message)
  }
  return res.json() as Promise<T>
}

export const api = {
  health: (): Promise<HealthResponse> =>
    fetch('/api/health').then((r) => handleResponse<HealthResponse>(r)),

  loadSample: (): Promise<AnalysisResult> =>
    fetch('/api/sample').then((r) => handleResponse<AnalysisResult>(r)),

  upload: (file: File): Promise<UploadResponse> => {
    const form = new FormData()
    form.append('file', file)
    return fetch('/api/upload', { method: 'POST', body: form }).then((r) =>
      handleResponse<UploadResponse>(r)
    )
  },

  analyse: (sessionId: string): Promise<AnalysisResult> =>
    fetch('/api/analyse', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: sessionId }),
    }).then((r) => handleResponse<AnalysisResult>(r)),

  getAlerts: (sessionId: string): Promise<ThreatAlert[]> =>
    fetch(`/api/alerts/${sessionId}`).then((r) => handleResponse<ThreatAlert[]>(r)),

  getChains: (sessionId: string): Promise<AttackChain[]> =>
    fetch(`/api/chains/${sessionId}`).then((r) => handleResponse<AttackChain[]>(r)),

  getGraph: (sessionId: string): Promise<GraphData> =>
    fetch(`/api/graph/${sessionId}`).then((r) => handleResponse<GraphData>(r)),

  generateReport: (sessionId: string): Promise<ReportResponse> =>
    fetch(`/api/report/${sessionId}`, { method: 'POST' }).then((r) =>
      handleResponse<ReportResponse>(r)
    ),

  chat: (sessionId: string, question: string): Promise<ChatResponse> =>
    fetch(`/api/chat/${sessionId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question }),
    }).then((r) => handleResponse<ChatResponse>(r)),
}
