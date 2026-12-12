import { useState } from 'react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import rehypeSanitize from 'rehype-sanitize'
import { FileText, Download, RefreshCw } from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'
import { api } from '../../api/client'
import { EmptyState } from '../shared/EmptyState'
import { LoadingSkeleton } from '../shared/LoadingSkeleton'

export function ForensicReports() {
  const { analysisResult, sessionId, report, reportAiMode, setReport, setAiMode } = useAnalysisStore()
  const [isGenerating, setIsGenerating] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (!analysisResult || !sessionId) {
    return (
      <EmptyState
        title="No active session"
        description="Load a dataset to generate a forensic report."
        icon={<FileText className="w-7 h-7" />}
      />
    )
  }

  const hasStubMarker = Boolean(
    report && (report.includes('Gemini API error') || report.includes('STUB MODE'))
  )
  const effectiveReportMode =
    reportAiMode === 'stub' || hasStubMarker ? 'stub' : reportAiMode

  const handleGenerate = async () => {
    setIsGenerating(true)
    setError(null)
    try {
      const result = await api.generateReport(sessionId)
      const isStubFallback =
        result.ai_mode !== 'live' ||
        result.report.includes('Gemini API error') ||
        result.report.includes('STUB MODE')
      const resolvedMode: 'stub' | 'live' = isStubFallback ? 'stub' : 'live'
      setReport(result.report, resolvedMode)
      setAiMode(resolvedMode)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setIsGenerating(false)
    }
  }

  const handleDownload = () => {
    if (!report) return
    const blob = new Blob([report], { type: 'text/markdown' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `breachscope-report-${sessionId.slice(0, 8)}.md`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
  }

  if (isGenerating) {
    return <LoadingSkeleton message="Generating forensic report…" />
  }

  return (
    <div className="p-6">
      <div className="flex items-center justify-between flex-wrap gap-3 mb-6">
        <div>
          <h1 className="text-2xl font-bold">Forensic Report</h1>
          <p className="text-white/40 text-sm mt-0.5">
            Session: <span className="font-mono">{sessionId.slice(0, 12)}…</span>
          </p>
        </div>

        <div className="flex items-center gap-2">
          {/* AI mode badge */}
          {effectiveReportMode && (
            <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono font-medium border ${
              effectiveReportMode === 'live'
                ? 'border-green-500/40 bg-green-500/10 text-green-400'
                : 'border-yellow-500/40 bg-yellow-500/10 text-yellow-400'
            }`}>
              <span className={`w-1.5 h-1.5 rounded-full ${effectiveReportMode === 'live' ? 'bg-green-400' : 'bg-yellow-400'}`} />
              {effectiveReportMode === 'live' ? 'LIVE AI' : 'STUB MODE'}
            </span>
          )}

          {/* Download button */}
          {report && (
            <button
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-white/15 bg-white/5 text-white/70 text-sm font-medium hover:bg-white/10 hover:text-white transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              Download .md
            </button>
          )}

          {/* Generate/regenerate button */}
          <button
            onClick={handleGenerate}
            className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-accent/10 border border-accent/30 text-accent text-sm font-medium hover:bg-accent/20 transition-colors"
          >
            {report ? (
              <><RefreshCw className="w-3.5 h-3.5" />Regenerate</>
            ) : (
              <><FileText className="w-3.5 h-3.5" />Generate Report</>
            )}
          </button>
        </div>
      </div>

      {/* Error */}
      {error && (
        <div className="mb-5 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-red-400 text-sm">
          {error}
        </div>
      )}

      {/* Pre-generation prompt */}
      {!report && !error && (
        <div className="rounded-xl border border-white/10 bg-surface p-8 text-center">
          <div className="w-16 h-16 rounded-2xl border border-white/10 bg-bg flex items-center justify-center mx-auto mb-4 text-white/30">
            <FileText className="w-7 h-7" />
          </div>
          <h3 className="font-semibold text-white/70 mb-2">Generate a Forensic Report</h3>
          <p className="text-sm text-white/40 max-w-md mx-auto leading-relaxed mb-6">
            The AI will produce a comprehensive forensic report covering the incident timeline,
            detected threats, attack chains, affected entities, and recommended remediation steps.
          </p>
          <div className="flex flex-wrap justify-center gap-3 text-xs text-white/50 mb-6">
            {[
              `${analysisResult.total_events} Events`,
              `${analysisResult.summary.total_alerts} Alerts`,
              `${analysisResult.summary.total_chains} Chains`,
            ].map((s) => (
              <span key={s} className="px-3 py-1 rounded-full border border-white/10 bg-bg">
                {s}
              </span>
            ))}
          </div>
          <button
            onClick={handleGenerate}
            className="inline-flex items-center gap-2 px-6 py-2.5 rounded-xl bg-accent text-bg font-semibold text-sm hover:bg-accent/90 transition-all shadow-[0_0_20px_rgba(0,212,255,0.2)]"
          >
            <FileText className="w-4 h-4" />
            Generate Report
          </button>
        </div>
      )}

      {/* Report content */}
      {report && (
        <div className="rounded-xl border border-white/10 bg-surface p-6">
          {/* Live AI confirmation banner (stub mode banner is embedded in the report markdown) */}
          {effectiveReportMode === 'live' && (
            <div className="flex items-center gap-2 px-3 py-2 rounded-lg border mb-5 text-xs font-mono border-green-500/30 bg-green-500/10 text-green-400">
              <span className="w-1.5 h-1.5 rounded-full shrink-0 bg-green-400" />
              ✓ LIVE AI — This report was generated by Gemini using your log evidence.
            </div>
          )}
          <div className="prose prose-invert max-w-none
            prose-headings:text-white prose-headings:font-bold
            prose-h1:text-2xl prose-h2:text-xl prose-h3:text-base
            prose-p:text-white/75 prose-p:leading-relaxed
            prose-li:text-white/75
            prose-strong:text-white
            prose-code:text-accent prose-code:bg-accent/10 prose-code:px-1.5 prose-code:py-0.5 prose-code:rounded prose-code:text-sm prose-code:font-mono
            prose-pre:bg-bg prose-pre:border prose-pre:border-white/10 prose-pre:rounded-xl
            prose-blockquote:border-l-accent prose-blockquote:text-white/60
            prose-hr:border-white/10
            prose-a:text-accent prose-a:no-underline hover:prose-a:underline
            prose-table:text-sm
            prose-th:text-white/80 prose-th:bg-white/5 prose-th:p-2
            prose-td:text-white/70 prose-td:border-white/10 prose-td:p-2">
            <ReactMarkdown
              remarkPlugins={[remarkGfm]}
              rehypePlugins={[rehypeSanitize]}
            >
              {report}
            </ReactMarkdown>
          </div>
        </div>
      )}
    </div>
  )
}
