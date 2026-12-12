interface LoadingSkeletonProps {
  message?: string
  className?: string
}

export function LoadingSkeleton({ message, className = '' }: LoadingSkeletonProps) {
  return (
    <div className={`flex flex-col items-center justify-center gap-4 py-20 ${className}`}>
      <div className="relative w-12 h-12">
        <div className="absolute inset-0 rounded-full border-2 border-accent/20" />
        <div className="absolute inset-0 rounded-full border-2 border-transparent border-t-accent animate-spin" />
      </div>
      {message && <p className="text-white/50 text-sm">{message}</p>}
    </div>
  )
}

export function CardSkeleton() {
  return (
    <div className="rounded-xl border border-white/10 bg-surface p-5 animate-pulse">
      <div className="h-4 bg-white/10 rounded w-1/3 mb-3" />
      <div className="h-3 bg-white/10 rounded w-2/3 mb-2" />
      <div className="h-3 bg-white/10 rounded w-1/2" />
    </div>
  )
}
