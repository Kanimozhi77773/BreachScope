import { useEffect } from 'react'
import { Shield, Upload } from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'

export function TopBar() {
  const { sessionId, analysisResult, aiMode, setAiMode, setCurrentPage } = useAnalysisStore()

  // Fetch AI mode from the backend health endpoint on mount and when session changes
  useEffect(() => {
    fetch('/api/health')
      .then((r) => r.json())
      .then((data: { ai_mode?: string }) => {
        if (data.ai_mode === 'live' || data.ai_mode === 'stub') {
          setAiMode(data.ai_mode)
        }
      })
      .catch(() => { /* ignore — badge stays current/stub */ })
  }, [setAiMode, sessionId])
  const eventCount = analysisResult?.total_events ?? null

  const shortSession = sessionId
    ? sessionId.length > 16
      ? sessionId.slice(0, 8) + '…' + sessionId.slice(-6)
      : sessionId
    : null

  return (
    <header className="h-14 shrink-0 bg-surface border-b border-white/10 flex items-center px-5 gap-4 z-10">
      {/* Branding */}
      <div className="flex items-center gap-2.5 mr-2">
        <div className="w-7 h-7 rounded-lg bg-accent/20 border border-accent/40 flex items-center justify-center">
          <Shield className="w-3.5 h-3.5 text-accent" />
        </div>
        <span className="font-semibold text-sm tracking-tight">BreachScope AI</span>
      </div>

      <div className="h-5 w-px bg-white/10" />

      {/* Session info */}
      <div className="flex items-center gap-2 text-xs">
        <span className="text-white/40 uppercase tracking-wider">Session</span>
        {shortSession ? (
          <span className="font-mono text-white/70 bg-white/5 border border-white/10 px-2 py-0.5 rounded">
            {shortSession}
          </span>
        ) : (
          <span className="text-white/30 italic">None</span>
        )}
      </div>

      {/* Event count */}
      {eventCount !== null && (
        <div className="flex items-center gap-1.5 text-xs">
          <span className="text-white/40 uppercase tracking-wider">Events</span>
          <span className="font-mono text-accent font-semibold">{eventCount.toLocaleString()}</span>
        </div>
      )}

      {/* AI mode badge */}
      <div className="ml-auto flex items-center gap-3">
        {aiMode === 'live' ? (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono font-medium border border-green-500/40 bg-green-500/10 text-green-400">
            <span className="w-1.5 h-1.5 rounded-full bg-green-400 animate-pulse" />
            LIVE AI
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono font-medium border border-yellow-500/40 bg-yellow-500/10 text-yellow-400">
            <span className="w-1.5 h-1.5 rounded-full bg-yellow-400 animate-pulse" />
            STUB MODE
          </span>
        )}

        {/* New investigation button */}
        <button
          onClick={() => setCurrentPage('log-analysis')}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-white/15 bg-white/5 text-white/70 text-xs font-medium hover:bg-white/10 hover:text-white transition-colors"
        >
          <Upload className="w-3.5 h-3.5" />
          New Investigation
        </button>
      </div>
    </header>
  )
}
