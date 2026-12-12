import { Upload } from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'

interface EmptyStateProps {
  title?: string
  description?: string
  icon?: React.ReactNode
}

export function EmptyState({
  title = 'No active session',
  description = 'Load a dataset first to view this page.',
  icon,
}: EmptyStateProps) {
  const setCurrentPage = useAnalysisStore((s) => s.setCurrentPage)

  return (
    <div className="flex flex-col items-center justify-center py-28 gap-5 text-center">
      <div className="w-16 h-16 rounded-2xl border border-white/10 bg-surface flex items-center justify-center text-white/30">
        {icon ?? <Upload className="w-7 h-7" />}
      </div>
      <div>
        <h3 className="text-lg font-semibold text-white/70 mb-2">{title}</h3>
        <p className="text-white/40 text-sm max-w-xs mx-auto">{description}</p>
      </div>
      <button
        onClick={() => setCurrentPage('log-analysis')}
        className="mt-2 inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-accent/10 border border-accent/30 text-accent text-sm font-medium hover:bg-accent/20 transition-colors"
      >
        <Upload className="w-4 h-4" />
        Go to Log Analysis
      </button>
    </div>
  )
}
