import { useState } from 'react'
import { ChevronDown, ChevronUp, Search } from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'
import { SeverityBadge, SeverityBar } from '../shared/SeverityBadge'
import { EmptyState } from '../shared/EmptyState'
import type { ThreatAlert } from '../../types'

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']

function formatTs(ts: string) {
  try { return new Date(ts).toLocaleString() } catch { return ts }
}

function AlertCard({
  alert,
  isSelected,
  onClick,
}: {
  alert: ThreatAlert
  isSelected: boolean
  onClick: () => void
}) {
  const [showAllEvents, setShowAllEvents] = useState(false)

  return (
    <div
      onClick={onClick}
      className={[
        'flex gap-3 rounded-xl border p-4 cursor-pointer transition-all',
        isSelected
          ? 'border-accent/40 bg-accent/5'
          : 'border-white/10 bg-surface hover:border-white/20 hover:bg-surface/80',
      ].join(' ')}
    >
      <SeverityBar severity={alert.severity} />

      <div className="flex-1 min-w-0">
        {/* Header row */}
        <div className="flex items-start gap-2 flex-wrap mb-2">
          <span className="font-mono text-xs text-white/40 shrink-0">{alert.alert_id}</span>
          <span className="font-mono text-[10px] px-1.5 py-0.5 rounded border border-white/10 bg-white/5 text-white/50">
            {alert.rule_id}
          </span>
          <SeverityBadge severity={alert.severity} size="sm" />
        </div>

        {/* Rule name */}
        <p className="font-semibold text-white/90 text-sm mb-1">{alert.rule_name}</p>

        {/* Description */}
        <p className="text-xs text-white/60 leading-relaxed mb-2">{alert.description}</p>

        {/* Detection reason */}
        <div className="rounded-lg bg-bg/60 border border-white/5 px-3 py-2 mb-2">
          <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">Detection Reason</p>
          <p className="text-xs text-white/70">{alert.detection_reason}</p>
        </div>

        {/* Meta row */}
        <div className="flex flex-wrap gap-4 text-xs text-white/50 mb-2">
          <span>Source: <span className="font-mono text-white/70">{alert.source_ip}</span></span>
          <span>First: <span className="font-mono">{formatTs(alert.first_seen)}</span></span>
          <span>Last: <span className="font-mono">{formatTs(alert.last_seen)}</span></span>
        </div>

        {/* Affected entities */}
        {alert.affected_entities.length > 0 && (
          <div className="flex flex-wrap gap-1.5 mb-2">
            {alert.affected_entities.map((e) => (
              <span key={e} className="text-[10px] font-mono px-2 py-0.5 rounded-full border border-white/10 bg-white/5 text-white/60">
                {e}
              </span>
            ))}
          </div>
        )}

        {/* Supporting events */}
        {alert.supporting_event_ids.length > 0 && (
          <div>
            <div className="flex flex-wrap gap-1.5">
              {(showAllEvents
                ? alert.supporting_event_ids
                : alert.supporting_event_ids.slice(0, 5)
              ).map((id) => (
                <span key={id} className="text-[10px] font-mono px-1.5 py-0.5 rounded border border-accent/20 bg-accent/5 text-accent/70">
                  {id}
                </span>
              ))}
            </div>
            {alert.supporting_event_ids.length > 5 && (
              <button
                onClick={(e) => { e.stopPropagation(); setShowAllEvents(!showAllEvents) }}
                className="mt-1.5 inline-flex items-center gap-1 text-[10px] text-white/40 hover:text-white/60 transition-colors"
              >
                {showAllEvents ? (
                  <><ChevronUp className="w-3 h-3" /> Show less</>
                ) : (
                  <><ChevronDown className="w-3 h-3" /> Show {alert.supporting_event_ids.length - 5} more</>
                )}
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  )
}

export function ThreatIntelligence() {
  const analysisResult = useAnalysisStore((s) => s.analysisResult)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [severityFilter, setSeverityFilter] = useState<string>('all')
  const [ruleFilter, setRuleFilter] = useState<string>('all')
  const [search, setSearch] = useState('')

  if (!analysisResult) {
    return (
      <EmptyState
        title="No threat data"
        description="Load a dataset to view threat intelligence alerts."
      />
    )
  }

  const { threats } = analysisResult

  const rules = Array.from(new Set(threats.map((t) => t.rule_name)))

  const filtered = threats
    .filter((t) => severityFilter === 'all' || t.severity.toLowerCase() === severityFilter)
    .filter((t) => ruleFilter === 'all' || t.rule_name === ruleFilter)
    .filter(
      (t) =>
        !search ||
        t.rule_name.toLowerCase().includes(search.toLowerCase()) ||
        t.description.toLowerCase().includes(search.toLowerCase()) ||
        t.source_ip.includes(search) ||
        t.detection_reason.toLowerCase().includes(search.toLowerCase())
    )
    .sort(
      (a, b) =>
        SEVERITY_ORDER.indexOf(a.severity.toLowerCase()) -
        SEVERITY_ORDER.indexOf(b.severity.toLowerCase())
    )

  return (
    <div className="p-6 flex flex-col gap-5">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-2xl font-bold">Threat Intelligence</h1>
          <p className="text-white/40 text-sm mt-0.5">{filtered.length} alerts</p>
        </div>

        {/* Filters */}
        <div className="flex items-center gap-2 flex-wrap">
          {/* Search */}
          <div className="relative">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-white/40" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search alerts…"
              className="pl-8 pr-3 py-1.5 rounded-lg border border-white/15 bg-surface text-sm text-white/80 placeholder:text-white/30 focus:outline-none focus:border-accent/50 w-48"
            />
          </div>

          {/* Severity filter */}
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-3 py-1.5 rounded-lg border border-white/15 bg-surface text-sm text-white/80 focus:outline-none focus:border-accent/50"
          >
            <option value="all">All Severities</option>
            {SEVERITY_ORDER.map((s) => (
              <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>
            ))}
          </select>

          {/* Rule filter */}
          <select
            value={ruleFilter}
            onChange={(e) => setRuleFilter(e.target.value)}
            className="px-3 py-1.5 rounded-lg border border-white/15 bg-surface text-sm text-white/80 focus:outline-none focus:border-accent/50 max-w-[200px]"
          >
            <option value="all">All Rules</option>
            {rules.map((r) => (
              <option key={r} value={r}>{r}</option>
            ))}
          </select>
        </div>
      </div>

      {/* Alert list */}
      <div className="space-y-3">
        {filtered.length === 0 ? (
          <div className="text-center py-16 text-white/40">No alerts match the current filters.</div>
        ) : (
          filtered.map((alert) => (
            <AlertCard
              key={alert.alert_id}
              alert={alert}
              isSelected={selectedId === alert.alert_id}
              onClick={() => setSelectedId(selectedId === alert.alert_id ? null : alert.alert_id)}
            />
          ))
        )}
      </div>
    </div>
  )
}
