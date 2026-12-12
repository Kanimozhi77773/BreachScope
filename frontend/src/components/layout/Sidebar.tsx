import {
  LayoutDashboard,
  Upload,
  AlertTriangle,
  GitBranch,
  Clock,
  PlayCircle,
  Bot,
  FileText,
} from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'
import type { Page } from '../../types'

interface NavItem {
  id: Page
  label: string
  icon: React.ReactNode
  requiresSession: boolean
}

const navItems: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: <LayoutDashboard className="w-4 h-4" />, requiresSession: true },
  { id: 'log-analysis', label: 'Log Analysis', icon: <Upload className="w-4 h-4" />, requiresSession: false },
  { id: 'threats', label: 'Threat Intelligence', icon: <AlertTriangle className="w-4 h-4" />, requiresSession: true },
  { id: 'graph', label: 'Attack Graph', icon: <GitBranch className="w-4 h-4" />, requiresSession: true },
  { id: 'timeline', label: 'Investigation Timeline', icon: <Clock className="w-4 h-4" />, requiresSession: true },
  { id: 'replay', label: 'Attack Replay', icon: <PlayCircle className="w-4 h-4" />, requiresSession: true },
  { id: 'ai', label: 'AI Investigator', icon: <Bot className="w-4 h-4" />, requiresSession: true },
  { id: 'reports', label: 'Forensic Reports', icon: <FileText className="w-4 h-4" />, requiresSession: true },
]

export function Sidebar() {
  const { currentPage, sessionId, setCurrentPage } = useAnalysisStore()

  return (
    <aside className="w-64 shrink-0 h-full bg-surface border-r border-white/10 flex flex-col py-4">
      <nav className="flex flex-col gap-1 px-3">
        {navItems.map((item) => {
          const isActive = currentPage === item.id
          const isDisabled = item.requiresSession && !sessionId
          const needsHighlight = item.id === 'log-analysis' && !sessionId

          return (
            <button
              key={item.id}
              onClick={() => {
                if (!isDisabled || !item.requiresSession) {
                  setCurrentPage(item.id)
                } else {
                  setCurrentPage('log-analysis')
                }
              }}
              className={[
                'flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all text-left w-full',
                isActive
                  ? 'bg-accent/15 text-accent border border-accent/30'
                  : isDisabled
                  ? 'text-white/25 cursor-not-allowed'
                  : needsHighlight
                  ? 'text-accent/80 hover:bg-accent/10 border border-accent/20'
                  : 'text-white/60 hover:bg-white/5 hover:text-white/90',
              ].join(' ')}
              title={isDisabled ? 'Load a dataset first' : item.label}
            >
              <span className={isActive ? 'text-accent' : isDisabled ? 'text-white/25' : 'text-white/40'}>
                {item.icon}
              </span>
              <span>{item.label}</span>
              {!sessionId && item.id === 'log-analysis' && (
                <span className="ml-auto w-1.5 h-1.5 rounded-full bg-accent animate-pulse" />
              )}
            </button>
          )
        })}
      </nav>

      <div className="mt-auto px-3 pb-2">
        <div className="rounded-lg border border-white/10 bg-bg/50 p-3">
          <p className="text-[10px] uppercase tracking-wider text-white/30 mb-1">Version</p>
          <p className="text-xs font-mono text-white/50">BreachScope AI v0.2.0</p>
        </div>
      </div>
    </aside>
  )
}
