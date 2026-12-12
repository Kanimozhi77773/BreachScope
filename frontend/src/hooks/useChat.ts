import { useState } from 'react'
import { api } from '../api/client'
import { useAnalysisStore } from '../store/analysisStore'

function uuid(): string {
  return `${Date.now()}-${Math.random().toString(36).slice(2)}`
}

export function useChat() {
  const store = useAnalysisStore()
  const [isTyping, setIsTyping] = useState(false)

  async function sendMessage(question: string) {
    if (!store.sessionId || !question.trim()) return

    store.addChatMessage({
      id: uuid(),
      role: 'user',
      content: question,
      timestamp: new Date(),
    })
    setIsTyping(true)

    try {
      const response = await api.chat(store.sessionId, question)
      const isStubFallback =
        response.ai_mode !== 'live' ||
        response.answer.includes('Gemini API error') ||
        response.answer.includes('STUB MODE')
      const resolvedMode: 'stub' | 'live' = isStubFallback ? 'stub' : 'live'
      store.setAiMode(resolvedMode)
      store.addChatMessage({
        id: uuid(),
        role: 'ai',
        content: response.answer,
        eventIds: response.event_ids,
        aiMode: resolvedMode,
        timestamp: new Date(),
      })
    } catch (e) {
      store.addChatMessage({
        id: uuid(),
        role: 'ai',
        content: `Error: ${e instanceof Error ? e.message : String(e)}`,
        timestamp: new Date(),
      })
    } finally {
      setIsTyping(false)
    }
  }

  return { sendMessage, isTyping }
}
