import { useState, useEffect, useRef } from 'react'
import { Play, Pause, SkipBack, SkipForward, RotateCcw } from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'
import { EmptyState } from '../shared/EmptyState'
import type { AttackStage } from '../../types'

const STAGE_STYLES: Record<string, { border: string; bg: string; text: string }> = {
  'Reconnaissance':       { border: 'border-blue-500',   bg: 'bg-blue-500/10',   text: 'text-blue-400' },
  'Brute Force':          { border: 'border-orange-500', bg: 'bg-orange-500/10', text: 'text-orange-400' },
  'Initial Access':       { border: 'border-red-500',    bg: 'bg-red-500/10',    text: 'text-red-400' },
  'Privilege Escalation': { border: 'border-purple-500', bg: 'bg-purple-500/10', text: 'text-purple-400' },
  'Lateral Movement':     { border: 'border-yellow-500', bg: 'bg-yellow-500/10', text: 'text-yellow-400' },
  'Data Exfiltration':    { border: 'border-red-600',    bg: 'bg-red-600/10',    text: 'text-red-500' },
}

function getStageStyle(name: string) {
  return (
    STAGE_STYLES[name] ??
    { border: 'border-white/20', bg: 'bg-white/5', text: 'text-white/70' }
  )
}

function formatTs(ts: string) {
  try { return new Date(ts).toLocaleString() } catch { return ts }
}

const SPEEDS = [0.5, 1, 2, 4]

export function AttackReplay() {
  const analysisResult = useAnalysisStore((s) => s.analysisResult)

  const [chainIdx, setChainIdx] = useState(0)
  const [stageIdx, setStageIdx] = useState(0)
  const [playing, setPlaying] = useState(false)
  const [speedIdx, setSpeedIdx] = useState(1) // default 1×
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const listRef = useRef<HTMLDivElement>(null)

  const chains = analysisResult?.chains ?? []
  const safeChainIdx = chains.length > 0 ? Math.min(chainIdx, chains.length - 1) : 0
  const chain = chains[safeChainIdx] ?? null
  const stages: AttackStage[] = chain?.stages ?? []
  const currentStage = stages[stageIdx] ?? null
  const speed = SPEEDS[speedIdx]
  const intervalMs = Math.round(1800 / speed)

  // Reset replay state when switching to a different session
  useEffect(() => {
    setChainIdx(0)
    setStageIdx(0)
    setPlaying(false)
  }, [analysisResult?.session_id])

  // Scroll active stage into view
  useEffect(() => {
    if (stages.length === 0) return
    const el = listRef.current?.querySelector('[data-active="true"]')
    if (el) el.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
  }, [stageIdx, stages.length])

  // Auto-play
  useEffect(() => {
    if (!playing || stages.length === 0) {
      if (intervalRef.current) clearInterval(intervalRef.current)
      return
    }
    intervalRef.current = setInterval(() => {
      setStageIdx((prev) => {
        if (prev >= stages.length - 1) {
          setPlaying(false)
          return prev
        }
        return prev + 1
      })
    }, intervalMs)
    return () => { if (intervalRef.current) clearInterval(intervalRef.current) }
  }, [playing, intervalMs, stages.length])

  // Reset on chain change
  useEffect(() => {
    setStageIdx(0)
    setPlaying(false)
  }, [safeChainIdx])

  if (!analysisResult) {
    return (
      <EmptyState
        title="No analysis loaded"
        description="Upload a log file or load the synthetic dataset to begin replaying attack chains."
      />
    )
  }

  if (chains.length === 0 || !chain) {
    return (
      <EmptyState
        title="No attack chains found"
        description="No correlated attack chains were detected in this dataset."
      />
    )
  }

  const reset = () => { setStageIdx(0); setPlaying(false) }
  const stepBack = () => { setStageIdx((p) => Math.max(0, p - 1)); setPlaying(false) }
  const stepForward = () => { setStageIdx((p) => Math.min(stages.length - 1, p + 1)); setPlaying(false) }
  const togglePlay = () => setPlaying((p) => !p)

  const pct = stages.length > 1 ? (stageIdx / (stages.length - 1)) * 100 : 100

  return (
    <div className="p-6 h-full flex flex-col gap-5">
      <div>
        <h1 className="text-2xl font-bold mb-1">Attack Replay</h1>
        <p className="text-white/40 text-sm">Step through the reconstructed attack timeline</p>
      </div>

      {/* Chain selector */}
      {chains.length > 1 && (
        <div className="flex items-center gap-3">
          <span className="text-xs text-white/50 uppercase tracking-wider">Chain</span>
          <select
            value={safeChainIdx}
            onChange={(e) => setChainIdx(Number(e.target.value))}
            className="px-3 py-1.5 rounded-lg border border-white/15 bg-surface text-white/80 text-sm focus:outline-none focus:border-accent/50"
          >
            {chains.map((c, i) => (
              <option key={c.chain_id} value={i}>{c.name}</option>
            ))}
          </select>
        </div>
      )}

      <div className="flex gap-5 flex-1 min-h-0">
        {/* Centre: current stage display */}
        <div className="flex-1 flex flex-col gap-4">
          {currentStage && (() => {
            const style = getStageStyle(currentStage.stage_name)
            return (
              <div className={`rounded-xl border-2 ${style.border} ${style.bg} p-6 flex-1`}>
                <div className="flex items-start justify-between mb-4">
                  <div>
                    <span className={`text-xs font-mono uppercase tracking-wider ${style.text}`}>
                      Stage {stageIdx + 1} of {stages.length}
                    </span>
                    <h2 className={`text-2xl font-bold mt-1 ${style.text}`}>{currentStage.stage_name}</h2>
                  </div>
                  <span className={`text-[10px] font-mono px-2 py-1 rounded border uppercase ${
                    currentStage.confidence === 'observed'
                      ? 'border-green-500/40 bg-green-500/10 text-green-400'
                      : 'border-yellow-500/40 bg-yellow-500/10 text-yellow-400'
                  }`}>
                    {currentStage.confidence}
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-4 mt-4">
                  <div>
                    <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">Time Range</p>
                    <p className="text-xs font-mono text-white/70">{formatTs(currentStage.timestamp_range[0])}</p>
                    <p className="text-[10px] text-white/40">→ {formatTs(currentStage.timestamp_range[1])}</p>
                  </div>
                  <div>
                    <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">Events</p>
                    <p className="text-sm font-mono text-white/70">{currentStage.event_ids.length} event{currentStage.event_ids.length !== 1 ? 's' : ''}</p>
                  </div>
                  <div className="col-span-2">
                    <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">Entities Involved</p>
                    <div className="flex flex-wrap gap-1.5 mt-1">
                      {currentStage.entities.map((e) => (
                        <span key={e} className="text-xs font-mono px-2 py-0.5 rounded border border-white/10 bg-bg/50 text-white/60">{e}</span>
                      ))}
                    </div>
                  </div>
                  {currentStage.alert_id && (
                    <div>
                      <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">Alert ID</p>
                      <p className="text-xs font-mono text-white/60">{currentStage.alert_id}</p>
                    </div>
                  )}
                </div>
              </div>
            )
          })()}

          {/* Progress bar */}
          <div className="rounded-xl border border-white/10 bg-surface p-4">
            <div className="flex justify-between text-[10px] text-white/40 mb-2 uppercase tracking-wider">
              <span>Progress</span>
              <span>{stageIdx + 1} / {stages.length}</span>
            </div>
            <div className="h-2 bg-white/5 rounded-full overflow-hidden">
              <div
                className="h-full bg-accent rounded-full transition-all duration-300"
                style={{ width: `${pct}%` }}
              />
            </div>
          </div>

          {/* Transport controls */}
          <div className="rounded-xl border border-white/10 bg-surface p-4 flex items-center justify-between gap-4 flex-wrap">
            <div className="flex items-center gap-2">
              <button onClick={reset} className="w-9 h-9 rounded-lg border border-white/15 bg-bg/50 flex items-center justify-center text-white/60 hover:text-white hover:border-white/30 transition-colors" title="Reset">
                <RotateCcw className="w-4 h-4" />
              </button>
              <button onClick={stepBack} disabled={stageIdx === 0} className="w-9 h-9 rounded-lg border border-white/15 bg-bg/50 flex items-center justify-center text-white/60 hover:text-white hover:border-white/30 transition-colors disabled:opacity-30 disabled:cursor-not-allowed" title="Step Back">
                <SkipBack className="w-4 h-4" />
              </button>
              <button onClick={togglePlay} className="w-11 h-11 rounded-xl border border-accent/40 bg-accent/10 flex items-center justify-center text-accent hover:bg-accent/20 transition-colors" title={playing ? 'Pause' : 'Play'}>
                {playing ? <Pause className="w-5 h-5" /> : <Play className="w-5 h-5" />}
              </button>
              <button onClick={stepForward} disabled={stageIdx >= stages.length - 1} className="w-9 h-9 rounded-lg border border-white/15 bg-bg/50 flex items-center justify-center text-white/60 hover:text-white hover:border-white/30 transition-colors disabled:opacity-30 disabled:cursor-not-allowed" title="Step Forward">
                <SkipForward className="w-4 h-4" />
              </button>
            </div>

            {/* Speed selector */}
            <div className="flex items-center gap-2">
              <span className="text-xs text-white/40">Speed</span>
              <div className="flex gap-1">
                {SPEEDS.map((s, i) => (
                  <button
                    key={s}
                    onClick={() => setSpeedIdx(i)}
                    className={`px-2.5 py-1 rounded text-xs font-mono border transition-colors ${
                      speedIdx === i
                        ? 'border-accent/50 bg-accent/15 text-accent'
                        : 'border-white/15 bg-bg/50 text-white/50 hover:text-white/80'
                    }`}
                  >
                    {s}×
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Right: event list */}
        <div className="w-64 shrink-0 rounded-xl border border-white/10 bg-surface p-4 flex flex-col">
          <p className="text-xs text-white/40 uppercase tracking-wider mb-3">All Stages</p>
          <div ref={listRef} className="flex-1 overflow-y-auto space-y-1.5">
            {stages.map((stage, i) => {
              const s = getStageStyle(stage.stage_name)
              const isActive = i === stageIdx
              return (
                <button
                  key={i}
                  data-active={isActive}
                  onClick={() => { setStageIdx(i); setPlaying(false) }}
                  className={`w-full text-left rounded-lg px-3 py-2.5 border transition-all ${
                    isActive
                      ? `${s.border} ${s.bg} ${s.text}`
                      : 'border-white/5 bg-bg/40 text-white/50 hover:bg-white/5 hover:text-white/70'
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <span className={`w-5 h-5 rounded-full border flex items-center justify-center text-[9px] font-mono shrink-0 ${
                      isActive ? `${s.border} ${s.text}` : 'border-white/20 text-white/30'
                    }`}>{i + 1}</span>
                    <span className="text-xs font-medium truncate">{stage.stage_name}</span>
                  </div>
                  <p className="text-[9px] mt-1 ml-7 opacity-60 font-mono">{stage.event_ids.length} evt</p>
                </button>
              )
            })}
          </div>
        </div>
      </div>
    </div>
  )
}
