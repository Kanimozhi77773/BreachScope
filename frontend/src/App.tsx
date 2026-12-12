import { useAnalysisStore } from './store/analysisStore'
import { Sidebar } from './components/layout/Sidebar'
import { TopBar } from './components/layout/TopBar'
import { Overview } from './components/pages/Overview'
import { LogAnalysis } from './components/pages/LogAnalysis'
import { ThreatIntelligence } from './components/pages/ThreatIntelligence'
import { AttackGraph } from './components/pages/AttackGraph'
import { InvestigationTimeline } from './components/pages/InvestigationTimeline'
import { AttackReplay } from './components/pages/AttackReplay'
import { AIInvestigator } from './components/pages/AIInvestigator'
import { ForensicReports } from './components/pages/ForensicReports'
import type { Page } from './types'

function PageContent({ page }: { page: Page }) {
  switch (page) {
    case 'overview':
      return <Overview />
    case 'log-analysis':
      return <LogAnalysis />
    case 'threats':
      return <ThreatIntelligence />
    case 'graph':
      return <AttackGraph />
    case 'timeline':
      return <InvestigationTimeline />
    case 'replay':
      return <AttackReplay />
    case 'ai':
      return <AIInvestigator />
    case 'reports':
      return <ForensicReports />
    default:
      return <LogAnalysis />
  }
}

export default function App() {
  const currentPage = useAnalysisStore((s) => s.currentPage)
  const isGraph = currentPage === 'graph'

  return (
    <div className="min-h-screen bg-bg text-white font-sans flex flex-col">
      {/* Top bar — full width */}
      <TopBar />

      {/* Body: sidebar + main */}
      <div className="flex flex-1 overflow-hidden" style={{ height: 'calc(100vh - 56px)' }}>
        {/* Sidebar */}
        <Sidebar />

        {/* Main content area */}
        <main
          className={[
            'flex-1 overflow-y-auto',
            isGraph ? 'overflow-hidden' : '',
          ].join(' ')}
        >
          <PageContent page={currentPage} />
        </main>
      </div>
    </div>
  )
}
