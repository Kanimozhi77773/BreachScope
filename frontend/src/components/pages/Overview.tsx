import { Activity, AlertTriangle, GitBranch, Users } from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'
import { SeverityBadge } from '../shared/SeverityBadge'
import { EmptyState } from '../shared/EmptyState'

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const SEVERITY_COLORS: Record<string, string> = {
  critical: 'bg-red-500',
  high: 'bg-orange-500',
  medium: 'bg-yellow-500',
  low: 'bg-green-500',
  info: 'bg-blue-500',
}

function formatTs(ts: string) {
  try {
    return new Date(ts).toLocaleString()
  } catch {
    return ts
  }
}

export function Overview() {
  const analysisResult = useAnalysisStore((s) => s.analysisResult)

  if (!analysisResult) {
    return (
      <EmptyState
        title="No analysis loaded"
        description="Upload a log file or load the synthetic dataset to begin investigating."
      />
    )
  }

  const { summary, threats, chains } = analysisResult

  // Collect unique affected entities across all chains
  const allEntities = new Set<string>()
  chains.forEach((c) => c.affected_entities.forEach((e) => allEntities.add(e)))

  // Top attacker IPs: deduplicate source_ip from threats, count alerts per IP
  const ipAlertCount: Record<string, number> = {}
  threats.forEach((t) => {
    if (t.source_ip) {
      ipAlertCount[t.source_ip] = (ipAlertCount[t.source_ip] ?? 0) + 1
    }
  })
  const topIPs = Object.entries(ipAlertCount)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)

  const summaryCards = [
    {
      label: 'Total Events',
      value: summary.total_events.toLocaleString(),
      icon: <Activity className="w-5 h-5 text-accent" />,
      color: 'text-accent',
    },
    {
      label: 'Threat Alerts',
      value: summary.total_alerts.toLocaleString(),
      icon: <AlertTriangle className="w-5 h-5 text-red-400" />,
      color: 'text-red-400',
    },
    {
      label: 'Attack Chains',
      value: summary.total_chains.toLocaleString(),
      icon: <GitBranch className="w-5 h-5 text-orange-400" />,
      color: 'text-orange-400',
    },
    {
      label: 'Affected Entities',
      value: allEntities.size.toLocaleString(),
      icon: <Users className="w-5 h-5 text-purple-400" />,
      color: 'text-purple-400',
    },
  ]

  // Sort threats: critical > high > medium > low > info
  const sortedThreats = [...threats].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity.toLowerCase()) -
      SEVERITY_ORDER.indexOf(b.severity.toLowerCase())
  )
  const topThreats = sortedThreats.slice(0, 5)

  // Severity bar total
  const severityTotal = SEVERITY_ORDER.reduce(
    (sum, s) => sum + (summary.by_severity[s] ?? 0),
    0
  )

  // Event categories
  const categories = Object.entries(summary.event_categories).sort((a, b) => b[1] - a[1])
  const catTotal = categories.reduce((sum, [, v]) => sum + v, 0)

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-2xl font-bold mb-1">Overview</h1>
        <p className="text-white/40 text-sm">Session: <span className="font-mono">{analysisResult.session_id}</span></p>
      </div>

      {/* Summary cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {summaryCards.map((card) => (
          <div key={card.label} className="rounded-xl border border-white/10 bg-surface p-5">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs text-white/40 uppercase tracking-wider">{card.label}</span>
              {card.icon}
            </div>
            <div className={`text-3xl font-bold font-mono ${card.color}`}>{card.value}</div>
          </div>
        ))}
      </div>

      {/* Severity breakdown */}
      <div className="rounded-xl border border-white/10 bg-surface p-5">
        <h2 className="text-sm font-semibold text-white/70 uppercase tracking-wider mb-4">Severity Breakdown</h2>
        <div className="flex h-6 rounded-full overflow-hidden gap-0.5">
          {SEVERITY_ORDER.map((sev) => {
            const count = summary.by_severity[sev] ?? 0
            if (count === 0 || severityTotal === 0) return null
            const pct = (count / severityTotal) * 100
            return (
              <div
                key={sev}
                className={`${SEVERITY_COLORS[sev]} transition-all`}
                style={{ width: `${pct}%` }}
                title={`${sev}: ${count}`}
              />
            )
          })}
        </div>
        <div className="flex flex-wrap gap-4 mt-3">
          {SEVERITY_ORDER.map((sev) => {
            const count = summary.by_severity[sev] ?? 0
            return (
              <div key={sev} className="flex items-center gap-1.5">
                <span className={`w-2.5 h-2.5 rounded-full ${SEVERITY_COLORS[sev]}`} />
                <span className="text-xs text-white/50 capitalize">{sev}</span>
                <span className="text-xs font-mono text-white/70">{count}</span>
              </div>
            )
          })}
        </div>
      </div>

      <div className="grid lg:grid-cols-2 gap-6">
        {/* Event category breakdown */}
        <div className="rounded-xl border border-white/10 bg-surface p-5">
          <h2 className="text-sm font-semibold text-white/70 uppercase tracking-wider mb-4">Event Categories</h2>
          <div className="space-y-2">
            {categories.slice(0, 8).map(([cat, count]) => {
              const pct = catTotal > 0 ? (count / catTotal) * 100 : 0
              return (
                <div key={cat}>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-white/60 capitalize">{cat.replace(/_/g, ' ')}</span>
                    <span className="font-mono text-white/50">{count}</span>
                  </div>
                  <div className="h-1.5 bg-white/5 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-accent/60 rounded-full transition-all"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              )
            })}
          </div>
        </div>

        {/* Recent alerts */}
        <div className="rounded-xl border border-white/10 bg-surface p-5">
          <h2 className="text-sm font-semibold text-white/70 uppercase tracking-wider mb-4">Recent Alerts</h2>
          <div className="space-y-2">
            {topThreats.map((alert) => (
              <div key={alert.alert_id} className="flex items-start gap-3 p-3 rounded-lg bg-bg/40 border border-white/5">
                <SeverityBadge severity={alert.severity} size="sm" />
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium text-white/90 truncate">{alert.rule_name}</p>
                  <p className="text-xs text-white/40 font-mono">{alert.source_ip} · {formatTs(alert.timestamp)}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Top attacker IPs */}
      {topIPs.length > 0 && (
        <div className="rounded-xl border border-white/10 bg-surface p-5">
          <h2 className="text-sm font-semibold text-white/70 uppercase tracking-wider mb-4">Top Attacker IPs</h2>
          <div className="space-y-2">
            {topIPs.map(([ip, count], i) => {
              const maxCount = topIPs[0][1]
              const pct = maxCount > 0 ? (count / maxCount) * 100 : 0
              return (
                <div key={ip} className="flex items-center gap-3">
                  <span className="text-xs text-white/30 font-mono w-4 shrink-0">{i + 1}</span>
                  <span className="text-xs font-mono text-white/80 w-32 shrink-0">{ip}</span>
                  <div className="flex-1 h-1.5 bg-white/5 rounded-full overflow-hidden">
                    <div className="h-full bg-red-500/70 rounded-full" style={{ width: `${pct}%` }} />
                  </div>
                  <span className="text-xs font-mono text-white/50 w-16 text-right shrink-0">{count} alert{count !== 1 ? 's' : ''}</span>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Attack chain summary */}
      {chains.length > 0 && (
        <div className="rounded-xl border border-white/10 bg-surface p-5">
          <h2 className="text-sm font-semibold text-white/70 uppercase tracking-wider mb-4">Attack Chains</h2>
          <div className="space-y-3">
            {chains.map((chain) => (
              <div key={chain.chain_id} className="flex flex-col gap-3 p-4 rounded-lg bg-bg/40 border border-white/5">
                <div className="flex items-start justify-between gap-2 flex-wrap">
                  <div>
                    <div className="flex items-center gap-2 mb-1">
                      <span className="text-sm font-semibold text-white/90">{chain.name}</span>
                      <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${
                        chain.confidence === 'high'
                          ? 'text-green-400 border-green-500/30 bg-green-500/10'
                          : 'text-yellow-400 border-yellow-500/30 bg-yellow-500/10'
                      }`}>{chain.confidence.toUpperCase()}</span>
                    </div>
                    <p className="text-xs text-white/50">
                      {chain.actor_ip && <span className="font-mono">Actor: {chain.actor_ip}</span>}
                      {chain.actor_user && <span className="font-mono"> · {chain.actor_user}</span>}
                      {' · '}{chain.stages.length} stages · {chain.total_events} events
                    </p>
                  </div>
                </div>
                {chain.hypothesis && (
                  <p className="text-xs text-white/55 leading-relaxed line-clamp-2 border-l-2 border-accent/30 pl-3 italic">
                    {chain.hypothesis}
                  </p>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
