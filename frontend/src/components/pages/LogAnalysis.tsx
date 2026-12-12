import { useState, useRef, useCallback } from 'react'
import { Upload, Database, CheckCircle, AlertCircle, ChevronRight, X } from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'
import { useAnalysis } from '../../hooks/useAnalysis'
import { LoadingSkeleton } from '../shared/LoadingSkeleton'

export function LogAnalysis() {
  const { sessionId, analysisResult, isLoading, loadingMessage, error, setCurrentPage, reset } =
    useAnalysisStore()
  const { loadSample, uploadFile } = useAnalysis()

  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [isDragging, setIsDragging] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const handleFileSelect = (file: File | null) => {
    if (!file) return
    if (!file.name.match(/\.(json|csv)$/i)) {
      alert('Only .json and .csv files are supported.')
      return
    }
    setSelectedFile(file)
  }

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault()
    setIsDragging(false)
    const file = e.dataTransfer.files[0]
    if (file) handleFileSelect(file)
  }, [])

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault()
    setIsDragging(true)
  }

  const handleDragLeave = () => setIsDragging(false)

  const handleUpload = async () => {
    if (!selectedFile) return
    await uploadFile(selectedFile)
  }

  if (isLoading) {
    return (
      <div className="flex flex-col items-center justify-center h-full">
        <LoadingSkeleton message={loadingMessage || 'Processing...'} />
      </div>
    )
  }

  // Active session — show info card
  if (sessionId && analysisResult) {
    return (
      <div className="p-6 max-w-2xl">
        <h1 className="text-2xl font-bold mb-6">Log Analysis</h1>

        {/* Success / current session card */}
        <div className="rounded-xl border border-green-500/30 bg-green-500/10 p-5 mb-6">
          <div className="flex items-start gap-3">
            <CheckCircle className="w-5 h-5 text-green-400 mt-0.5 shrink-0" />
            <div className="flex-1 min-w-0">
              <p className="font-semibold text-green-400 mb-1">Analysis complete</p>
              <p className="text-sm text-white/60">
                Session{' '}
                <span className="font-mono text-white/80">{analysisResult.session_id.slice(0, 12)}…</span>
                {' '}— {analysisResult.total_events.toLocaleString()} events analysed,{' '}
                {analysisResult.summary.total_alerts} alerts detected.
              </p>
            </div>
            <button
              onClick={() => setCurrentPage('overview')}
              className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-green-500/20 border border-green-500/40 text-green-400 text-xs font-medium hover:bg-green-500/30 transition-colors"
            >
              View Results
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="rounded-xl border border-white/10 bg-surface p-5">
          <p className="text-sm text-white/60 mb-4">Start a new investigation? This will clear the current session.</p>
          <button
            onClick={() => {
              reset()
              setSelectedFile(null)
            }}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-red-500/30 bg-red-500/10 text-red-400 text-sm font-medium hover:bg-red-500/20 transition-colors"
          >
            <X className="w-4 h-4" />
            Clear Session & Start New
          </button>
        </div>
      </div>
    )
  }

  return (
    <div className="p-6 max-w-2xl">
      <h1 className="text-2xl font-bold mb-2">Log Analysis</h1>
      <p className="text-white/50 text-sm mb-8">
        Upload a security log file or load the synthetic dataset to begin threat analysis.
      </p>

      {/* Error banner */}
      {error && (
        <div className="flex items-start gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-4 mb-6">
          <AlertCircle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold text-red-400 text-sm">Analysis failed</p>
            <p className="text-xs text-red-400/70 mt-0.5">{error}</p>
          </div>
        </div>
      )}

      {/* Drop zone */}
      <div
        onDrop={handleDrop}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onClick={() => fileInputRef.current?.click()}
        className={[
          'rounded-xl border-2 border-dashed p-10 text-center cursor-pointer transition-all',
          isDragging
            ? 'border-accent bg-accent/10 scale-[1.01]'
            : selectedFile
            ? 'border-green-500/50 bg-green-500/5'
            : 'border-white/15 bg-surface hover:border-accent/40 hover:bg-accent/5',
        ].join(' ')}
      >
        <input
          ref={fileInputRef}
          type="file"
          accept=".json,.csv"
          className="hidden"
          onChange={(e) => handleFileSelect(e.target.files?.[0] ?? null)}
        />
        {selectedFile ? (
          <div className="flex flex-col items-center gap-3">
            <CheckCircle className="w-10 h-10 text-green-400" />
            <p className="font-medium text-white/80">{selectedFile.name}</p>
            <p className="text-xs text-white/40">
              {(selectedFile.size / 1024).toFixed(1)} KB · Click to change
            </p>
          </div>
        ) : (
          <div className="flex flex-col items-center gap-3">
            <Upload className="w-10 h-10 text-white/30" />
            <div>
              <p className="font-medium text-white/60">Drop a log file here</p>
              <p className="text-xs text-white/40 mt-1">or click to browse — .json or .csv</p>
            </div>
          </div>
        )}
      </div>

      {/* Upload button */}
      <button
        onClick={handleUpload}
        disabled={!selectedFile}
        className="mt-4 w-full inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl bg-accent text-bg font-semibold text-sm hover:bg-accent/90 disabled:opacity-30 disabled:cursor-not-allowed transition-all shadow-[0_0_20px_rgba(0,212,255,0.2)] disabled:shadow-none"
      >
        <Upload className="w-4 h-4" />
        Upload &amp; Analyse
      </button>

      {/* OR divider */}
      <div className="relative my-6 flex items-center gap-4">
        <div className="flex-1 h-px bg-white/10" />
        <span className="text-xs text-white/30 uppercase tracking-wider">or</span>
        <div className="flex-1 h-px bg-white/10" />
      </div>

      {/* Load sample */}
      <div className="rounded-xl border border-white/10 bg-surface p-5">
        <div className="flex items-start gap-4">
          <div className="w-10 h-10 rounded-lg border border-accent/30 bg-accent/10 flex items-center justify-center shrink-0">
            <Database className="w-5 h-5 text-accent" />
          </div>
          <div className="flex-1 min-w-0">
            <p className="font-semibold text-white/90 mb-1">Load Synthetic Dataset</p>
            <p className="text-xs text-white/50 leading-relaxed">
              A pre-generated dataset with 86 security events spanning brute-force attacks,
              privilege escalation, lateral movement, and data exfiltration. Perfect for
              exploring BreachScope's capabilities without uploading real logs.
            </p>
          </div>
        </div>
        <button
          onClick={loadSample}
          className="mt-4 w-full inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg border border-accent/30 bg-accent/10 text-accent font-medium text-sm hover:bg-accent/20 transition-colors"
        >
          <Database className="w-4 h-4" />
          Load Synthetic Dataset
        </button>
      </div>
    </div>
  )
}
