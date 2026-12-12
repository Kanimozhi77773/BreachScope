import type { Node as RFNode, Edge as RFEdge } from 'reactflow'

export type { RFNode, RFEdge }

export type Page =
  | 'overview'
  | 'log-analysis'
  | 'threats'
  | 'graph'
  | 'timeline'
  | 'replay'
  | 'ai'
  | 'reports'

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type AiMode = 'stub' | 'live'

export interface LogEvent {
  event_id: string
  timestamp: string
  source_ip: string
  dest_ip?: string
  dest_port?: number
  hostname?: string
  user?: string
  action: string
  resource?: string
  status: string
  severity: string
  bytes_transferred?: number
  file_access_count?: number
  event_category?: string
  raw: Record<string, unknown>
}

export interface ThreatAlert {
  alert_id: string
  rule_id: string
  rule_name: string
  severity: string
  source_ip: string
  timestamp: string
  description: string
  supporting_event_ids: string[]
  detection_reason: string
  affected_entities: string[]
  first_seen: string
  last_seen: string
}

export interface AttackStage {
  stage_name: string
  alert_id: string | null
  event_ids: string[]
  timestamp_range: [string, string]
  entities: string[]
  confidence: 'observed' | 'inferred'
}

export interface AttackChain {
  chain_id: string
  name: string
  actor_ip: string | null
  actor_user: string | null
  stages: AttackStage[]
  affected_entities: string[]
  detection_reasons: string[]
  confidence: string
  hypothesis: string
  first_seen: string
  last_seen: string
  total_events: number
}

export interface AnalysisSummary {
  total_events: number
  total_alerts: number
  total_chains: number
  by_severity: Record<string, number>
  by_rule: Record<string, number>
  event_categories: Record<string, number>
}

export interface AnalysisResult {
  session_id: string
  total_events: number
  threats: ThreatAlert[]
  chains: AttackChain[]
  graph: { nodes: RFNode[]; edges: RFEdge[] }
  analysed_at: string
  summary: AnalysisSummary
}

export interface UploadResponse {
  session_id: string
  total_events: number
  events: LogEvent[]
}

export interface GraphData {
  nodes: RFNode[]
  edges: RFEdge[]
}

export interface ChatMessage {
  id: string
  role: 'user' | 'ai'
  content: string
  eventIds?: string[]
  aiMode?: string
  timestamp: Date
}

export interface HealthResponse {
  status: string
  ai_mode: string
  model: string | null
  ai_error?: string | null
  version: string
}

export interface ChatResponse {
  answer: string
  event_ids: string[]
  ai_mode: string
}

export interface ReportResponse {
  report: string
  ai_mode: string
  session_id: string
  total_events: number
  total_alerts: number
}
