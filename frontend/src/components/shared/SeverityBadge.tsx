interface SeverityBadgeProps {
  severity: string
  size?: 'sm' | 'md'
}

const severityConfig: Record<string, { bg: string; text: string; border: string }> = {
  critical: { bg: 'bg-red-500/15', text: 'text-red-400', border: 'border-red-500/30' },
  high: { bg: 'bg-orange-500/15', text: 'text-orange-400', border: 'border-orange-500/30' },
  medium: { bg: 'bg-yellow-500/15', text: 'text-yellow-400', border: 'border-yellow-500/30' },
  low: { bg: 'bg-green-500/15', text: 'text-green-400', border: 'border-green-500/30' },
  info: { bg: 'bg-blue-500/15', text: 'text-blue-400', border: 'border-blue-500/30' },
}

export function SeverityBadge({ severity, size = 'md' }: SeverityBadgeProps) {
  const cfg = severityConfig[severity.toLowerCase()] ?? severityConfig['info']
  const sizeClass = size === 'sm' ? 'text-[10px] px-1.5 py-0.5' : 'text-xs px-2.5 py-1'
  return (
    <span
      className={`inline-flex items-center rounded-full border font-mono font-semibold uppercase tracking-wider ${cfg.bg} ${cfg.text} ${cfg.border} ${sizeClass}`}
    >
      {severity}
    </span>
  )
}

export function SeverityBar({ severity }: { severity: string }) {
  const colorMap: Record<string, string> = {
    critical: 'bg-red-500',
    high: 'bg-orange-500',
    medium: 'bg-yellow-500',
    low: 'bg-green-500',
    info: 'bg-blue-500',
  }
  return (
    <div
      className={`w-1 self-stretch rounded-full ${colorMap[severity.toLowerCase()] ?? 'bg-white/20'}`}
    />
  )
}
