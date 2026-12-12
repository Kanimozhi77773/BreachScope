import { useState } from 'react'
import { ChevronDown, ChevronUp } from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'
import { EmptyState } from '../shared/EmptyState'
import type { AttackChain, AttackStage } from '../../types'

function formatTs(ts: string) {
  try { return new Date(ts).toLocaleString() } catch { return ts }
}

const STAGE_COLORS: Record<string, string> = {
  'reconnaissance': 'border-blue-500/50 bg-blue-500/10',
  'brute force': 'border-orange-500/50 bg-orange-500/10',
  'initial access': 'border-red-500/50 bg-red-500/10',
  'privilege escalation': 'border-purple-500/50 bg-purple-500/10',
  'lateral movement': 'border-yellow-500/50 bg-yellow-500/10',
  'data exfiltration': 'border-red-600/60 bg-red-600/15',
}

function getStageColor(name: string): string {
  const lower = name.toLowerCase()
  for (const [key, cls] of Object.entries(STAGE_COLORS)) {
    if (lower.includes(key)) return cls
  }
  return 'border-white/15 bg-white/5'
}

function StageCard({ stage, index }: { stage: AttackStage; index: number }) {
  const [expanded, setExpanded] = useState(false)
  const colorClass = getStageColor(stage.stage_name)

  return (
    <div className="relative pl-10">
      {/* Timeline connector */}
      <div className="absolute left-3.5 top-0 bottom-0 w-px bg-white/10" />
      {/* Timeline dot */}
      <div className={`absolute left-2 top-5 w-3 h-3 rounded-full border-2 ${
        stage.confidence === 'observed' ? 'border-accent bg-accent/30' : 'border-white/30 bg-white/10'
      }`} />

      <div className={`rounded-xl border p-4 mb-4 ${colorClass}`}>
        <div className="flex items-start justify-between gap-3 mb-2">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-[10px] text-white/40">#{index + 1}</span>
            <h3 className="font-semibold text-white/90 text-sm">{stage.stage_name}</h3>
            <span className={`text-[9px] font-mono px-1.5 py-0.5 rounded border uppercase tracking-wider ${
              stage.confidence === 'observed'
                ? 'border-accent/30 bg-accent/10 text-accent'
                : 'border-yellow-500/30 bg-yellow-500/10 text-yellow-400'
            }`}>
              {stage.confidence}
            </span>
          </div>
        </div>

        {/* Time range */}
        <p className="text-[11px] text-white/50 font-mono mb-2">
          {formatTs(stage.timestamp_range[0])} → {formatTs(stage.timestamp_range[1])}
        </p>

        {/* Meta */}
        <div className="flex flex-wrap gap-4 text-xs text-white/50 mb-2">
          <span>{stage.event_ids.length} events</span>
          {stage.alert_id && (
            <span>Alert: <span className="font-mono text-white/70">{stage.alert_id}</span></span>
          )}
        </div>

        {/* Entities */}
        {stage.entities.length > 0 && (
          <div className="flex flex-wrap gap-1.5 mb-2">
            {stage.entities.map((e) => (
              <span key={e} className="text-[10px] font-mono px-2 py-0.5 rounded-full border border-white/10 bg-white/5 text-white/60">
                {e}
              </span>
            ))}
          </div>
        )}

        {/* Event IDs expandable */}
        {stage.event_ids.length > 0 && (
          <div>
            <button
              onClick={() => setExpanded(!expanded)}
              className="inline-flex items-center gap-1 text-[10px] text-white/40 hover:text-white/60 transition-colors mt-1"
            >
              {expanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
              {expanded ? 'Hide' : 'Show'} event IDs ({stage.event_ids.length})
            </button>
            {expanded && (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {stage.event_ids.slice(0, 10).map((id) => (
                  <span key={id} className="text-[9px] font-mono px-1.5 py-0.5 rounded border border-accent/20 bg-accent/5 text-accent/70">
                    {id}
                  </span>
                ))}
                {stage.event_ids.length > 10 && (
                  <span className="text-[9px] text-white/30 self-center">+{stage.event_ids.length - 10} more</span>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}

function ChainMeta({ chain }: { chain: AttackChain }) {
  return (
    <div className="rounded-xl border border-white/10 bg-surface p-5 mb-6">
      <h2 className="text-sm font-semibold text-white/70 uppercase tracking-wider mb-4">Chain Metadata</h2>
      <div className="grid grid-cols-2 gap-4 text-xs mb-4">
        {chain.actor_ip && (
          <div>
            <p className="text-white/40 uppercase tracking-wider mb-0.5">Actor IP</p>
            <p className="font-mono text-white/80">{chain.actor_ip}</p>
          </div>
        )}
        {chain.actor_user && (
          <div>
            <p className="text-white/40 uppercase tracking-wider mb-0.5">Actor User</p>
            <p className="font-mono text-white/80">{chain.actor_user}</p>
          </div>
        )}
        <div>
          <p className="text-white/40 uppercase tracking-wider mb-0.5">Confidence</p>
          <p className="font-mono text-white/80">{chain.confidence}</p>
        </div>
        <div>
          <p className="text-white/40 uppercase tracking-wider mb-0.5">Total Events</p>
          <p className="font-mono text-white/80">{chain.total_events}</p>
        </div>
        <div>
          <p className="text-white/40 uppercase tracking-wider mb-0.5">First Seen</p>
          <p className="font-mono text-white/80">{formatTs(chain.first_seen)}</p>
        </div>
        <div>
          <p className="text-white/40 uppercase tracking-wider mb-0.5">Last Seen</p>
          <p className="font-mono text-white/80">{formatTs(chain.last_seen)}</p>
        </div>
      </div>

      {/* Hypothesis */}
      {chain.hypothesis && (
        <div className="rounded-lg bg-bg/60 border border-white/5 p-3 mb-3">
          <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">Hypothesis</p>
          <p className="text-xs text-white/70 leading-relaxed">{chain.hypothesis}</p>
        </div>
      )}

      {/* Detection reasons */}
      {chain.detection_reasons.length > 0 && (
        <div>
          <p className="text-[10px] text-white/40 uppercase tracking-wider mb-2">Detection Reasons</p>
          <ul className="space-y-1">
            {chain.detection_reasons.map((r, i) => (
              <li key={i} className="text-xs text-white/60 flex items-start gap-2">
                <span className="text-accent mt-0.5">›</span>
                {r}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

export function InvestigationTimeline() {
  const analysisResult = useAnalysisStore((s) => s.analysisResult)
  const [selectedChainIdx, setSelectedChainIdx] = useState(0)

  if (!analysisResult) {
    return (
      <EmptyState
        title="No timeline data"
        description="Load a dataset to explore the investigation timeline."
      />
    )
  }

  const { chains } = analysisResult

  if (chains.length === 0) {
    return (
      <div className="p-6">
        <h1 className="text-2xl font-bold mb-4">Investigation Timeline</h1>
        <div className="text-center py-16 text-white/40">No attack chains detected in this dataset.</div>
      </div>
    )
  }

  const chain = chains[selectedChainIdx]

  return (
    <div className="p-6">
      <h1 className="text-2xl font-bold mb-6">Investigation Timeline</h1>

      {/* Chain selector tabs */}
      {chains.length > 1 && (
        <div className="flex gap-2 mb-6 overflow-x-auto pb-1">
          {chains.map((c, i) => (
            <button
              key={c.chain_id}
              onClick={() => setSelectedChainIdx(i)}
              className={[
                'shrink-0 px-4 py-2 rounded-lg border text-sm font-medium transition-all',
                selectedChainIdx === i
                  ? 'border-accent/40 bg-accent/10 text-accent'
                  : 'border-white/10 bg-surface text-white/60 hover:text-white/80 hover:border-white/20',
              ].join(' ')}
            >
              {c.name}
            </button>
          ))}
        </div>
      )}

      {/* Chain name */}
      <div className="mb-5">
        <h2 className="text-lg font-semibold text-white/90">{chain.name}</h2>
        <p className="text-xs text-white/40 font-mono mt-0.5">{chain.chain_id}</p>
      </div>

      <div className="grid lg:grid-cols-[1fr_320px] gap-6">
        {/* Timeline stages */}
        <div>
          {chain.stages.map((stage, i) => (
            <StageCard key={`${stage.stage_name}-${i}`} stage={stage} index={i} />
          ))}
        </div>

        {/* Meta panel */}
        <div className="lg:sticky lg:top-4 self-start">
          <ChainMeta chain={chain} />
        </div>
      </div>
    </div>
  )
}
