import { Children, isValidElement, useState, useRef, useEffect, type ReactNode } from 'react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import rehypeSanitize from 'rehype-sanitize'
import { Send, Bot } from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'
import { useChat } from '../../hooks/useChat'
import { EmptyState } from '../shared/EmptyState'

const SUGGESTED_QUESTIONS = [
  'How did the attacker gain initial access?',
  'Which systems were compromised?',
  'What evidence supports the attack chain?',
  'Was any data exfiltrated?',
  'What remediation steps are recommended?',
  'Who is the primary threat actor?',
]

function formatTime(d: Date) {
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

function renderEvidenceBadge(text: string): JSX.Element | null {
  if (text === '[OBSERVED]') {
    return (
      <mark className="not-prose bg-green-500/20 text-green-400 border border-green-500/40 rounded px-1 py-0.5 text-[10px] font-mono font-semibold uppercase tracking-wider not-italic">
        OBSERVED
      </mark>
    )
  }
  if (text === '[HYPOTHESIS]') {
    return (
      <mark className="not-prose bg-yellow-500/20 text-yellow-400 border border-yellow-500/40 rounded px-1 py-0.5 text-[10px] font-mono font-semibold uppercase tracking-wider not-italic">
        HYPOTHESIS
      </mark>
    )
  }
  return null
}

function renderTextWithBadges(text: string, keyPrefix: string): ReactNode {
  const parts = text.split(/(\[(?:OBSERVED|HYPOTHESIS)\])/g)
  if (parts.length === 1) return text
  return parts.map((part, idx) => {
    const badge = renderEvidenceBadge(part)
    if (badge) {
      return <span key={`${keyPrefix}-${idx}`}>{badge}</span>
    }
    return part
  })
}

function renderChildrenWithBadges(children: ReactNode, keyPrefix = 'b'): ReactNode {
  return Children.map(children, (child, idx) => {
    if (typeof child === 'string') {
      return renderTextWithBadges(child, `${keyPrefix}-${idx}`)
    }
    return child
  })
}

export function AIInvestigator() {
  const { analysisResult, chatMessages, sessionId } = useAnalysisStore()
  const { sendMessage, isTyping } = useChat()
  const [input, setInput] = useState('')
  const bottomRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [chatMessages, isTyping])

  if (!analysisResult || !sessionId) {
    return (
      <EmptyState
        title="No active session"
        description="Load a dataset to start investigating with AI."
        icon={<Bot className="w-7 h-7" />}
      />
    )
  }

  const handleSend = async () => {
    const q = input.trim()
    if (!q || isTyping) return
    setInput('')
    await sendMessage(q)
  }

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleSend()
    }
  }

  return (
    <div className="flex flex-col h-full">
      {/* Header */}
      <div className="px-5 py-4 border-b border-white/10 bg-surface shrink-0">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-accent/10 border border-accent/30 flex items-center justify-center">
            <Bot className="w-4 h-4 text-accent" />
          </div>
          <div>
            <h1 className="font-semibold text-sm">AI Investigator</h1>
            <p className="text-[11px] text-white/40">
              {analysisResult.total_events} events · {analysisResult.summary.total_alerts} alerts · Session{' '}
              <span className="font-mono">{sessionId.slice(0, 8)}…</span>
            </p>
          </div>
        </div>
      </div>

      {/* Message area */}
      <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
        {/* Suggested questions */}
        {chatMessages.length === 0 && (
          <div className="mt-4">
            <p className="text-xs text-white/40 uppercase tracking-wider mb-3">Suggested Questions</p>
            <div className="flex flex-wrap gap-2">
              {SUGGESTED_QUESTIONS.map((q) => (
                <button
                  key={q}
                  onClick={() => sendMessage(q)}
                  disabled={isTyping}
                  className="px-3 py-1.5 rounded-full border border-white/15 bg-surface text-xs text-white/70 hover:border-accent/40 hover:text-accent hover:bg-accent/5 transition-all disabled:opacity-40"
                >
                  {q}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Messages */}
        {chatMessages.map((msg) => (
          <div
            key={msg.id}
            className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
          >
            {msg.role === 'user' ? (
              <div className="max-w-[80%] rounded-xl px-4 py-3 bg-accent/15 border border-accent/30">
                <p className="text-sm text-white/90">{msg.content}</p>
                <p className="text-[10px] text-white/30 mt-1 text-right">{formatTime(msg.timestamp)}</p>
              </div>
            ) : (
              <div className="max-w-[85%] rounded-xl border border-white/10 bg-surface px-4 py-3">
                {/* STUB mode banner */}
                {(msg.aiMode === 'stub' ||
                  msg.content.includes('Gemini API error') ||
                  msg.content.includes('STUB MODE')) && (
                  <div className="flex items-center gap-1.5 mb-2 px-2 py-1 rounded bg-yellow-500/10 border border-yellow-500/20">
                    <span className="w-1.5 h-1.5 rounded-full bg-yellow-400" />
                    <span className="text-[10px] font-mono text-yellow-400 uppercase tracking-wider">Stub Mode</span>
                  </div>
                )}

                {/* Markdown content */}
                <div className="prose prose-invert prose-sm max-w-none
                  prose-p:text-white/80 prose-p:leading-relaxed
                  prose-headings:text-white/90 prose-headings:font-semibold
                  prose-code:text-accent prose-code:bg-accent/10 prose-code:px-1 prose-code:py-0.5 prose-code:rounded prose-code:text-xs
                  prose-pre:bg-bg prose-pre:border prose-pre:border-white/10
                  prose-li:text-white/80
                  prose-a:text-accent">
                  <ReactMarkdown
                    remarkPlugins={[remarkGfm]}
                    rehypePlugins={[rehypeSanitize]}
                    components={{
                      p: ({ children }) => <p>{renderChildrenWithBadges(children, 'p')}</p>,
                      li: ({ children }) => <li>{renderChildrenWithBadges(children, 'li')}</li>,
                      blockquote: ({ children }) => <blockquote>{renderChildrenWithBadges(children, 'bq')}</blockquote>,
                      td: ({ children }) => <td>{renderChildrenWithBadges(children, 'td')}</td>,
                      th: ({ children }) => <th>{renderChildrenWithBadges(children, 'th')}</th>,
                      h1: ({ children }) => <h1>{renderChildrenWithBadges(children, 'h1')}</h1>,
                      h2: ({ children }) => <h2>{renderChildrenWithBadges(children, 'h2')}</h2>,
                      h3: ({ children }) => <h3>{renderChildrenWithBadges(children, 'h3')}</h3>,
                      h4: ({ children }) => <h4>{renderChildrenWithBadges(children, 'h4')}</h4>,
                      strong: ({ children }) => {
                        const arr = Children.toArray(children)
                        if (arr.length === 1 && typeof arr[0] === 'string') {
                          const badge = renderEvidenceBadge(arr[0].trim())
                          if (badge) return badge
                        }
                        if (arr.length === 1 && isValidElement(arr[0]) && arr[0].type === 'mark') {
                          return arr[0]
                        }
                        return <strong>{renderChildrenWithBadges(children, 'strong')}</strong>
                      },
                      em: ({ children }) => {
                        const arr = Children.toArray(children)
                        if (arr.length === 1 && typeof arr[0] === 'string') {
                          const badge = renderEvidenceBadge(arr[0].trim())
                          if (badge) return badge
                        }
                        if (arr.length === 1 && isValidElement(arr[0]) && arr[0].type === 'mark') {
                          return arr[0]
                        }
                        return <em>{renderChildrenWithBadges(children, 'em')}</em>
                      },
                    }}
                  >
                    {msg.content}
                  </ReactMarkdown>
                </div>

                {/* Event ID chips */}
                {msg.eventIds && msg.eventIds.length > 0 && (
                  <div className="mt-3 pt-3 border-t border-white/5">
                    <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1.5">Referenced Events</p>
                    <div className="flex flex-wrap gap-1.5">
                      {msg.eventIds.map((id) => (
                        <span key={id} className="text-[9px] font-mono px-1.5 py-0.5 rounded border border-accent/20 bg-accent/5 text-accent/70">
                          {id}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <p className="text-[10px] text-white/30 mt-2">{formatTime(msg.timestamp)}</p>
              </div>
            )}
          </div>
        ))}

        {/* Typing indicator */}
        {isTyping && (
          <div className="flex justify-start">
            <div className="rounded-xl border border-white/10 bg-surface px-4 py-3">
              <div className="flex gap-1 items-center h-4">
                <span className="w-1.5 h-1.5 rounded-full bg-white/40 animate-bounce [animation-delay:0ms]" />
                <span className="w-1.5 h-1.5 rounded-full bg-white/40 animate-bounce [animation-delay:150ms]" />
                <span className="w-1.5 h-1.5 rounded-full bg-white/40 animate-bounce [animation-delay:300ms]" />
              </div>
            </div>
          </div>
        )}

        <div ref={bottomRef} />
      </div>

      {/* Input bar */}
      <div className="shrink-0 px-5 py-4 border-t border-white/10 bg-surface">
        <div className="flex items-end gap-2">
          <textarea
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Ask a question about the investigation…"
            rows={1}
            disabled={isTyping}
            className="flex-1 px-4 py-2.5 rounded-xl border border-white/15 bg-bg text-sm text-white/90 placeholder:text-white/30 focus:outline-none focus:border-accent/50 resize-none disabled:opacity-50 max-h-32 overflow-y-auto"
            style={{ minHeight: '44px' }}
          />
          <button
            onClick={handleSend}
            disabled={!input.trim() || isTyping}
            className="shrink-0 w-10 h-10 rounded-xl bg-accent text-bg flex items-center justify-center hover:bg-accent/90 disabled:opacity-30 disabled:cursor-not-allowed transition-all"
          >
            <Send className="w-4 h-4" />
          </button>
        </div>
        <p className="text-[10px] text-white/25 mt-1.5">Press Enter to send · Shift+Enter for new line</p>
      </div>
    </div>
  )
}
