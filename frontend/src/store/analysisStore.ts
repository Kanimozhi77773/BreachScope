import { create } from 'zustand'
import type { AnalysisResult, GraphData, ChatMessage, Page } from '../types'

interface AnalysisStore {
  // Session state
  sessionId: string | null
  aiMode: 'stub' | 'live' | null

  // Analysis data
  analysisResult: AnalysisResult | null
  graphData: GraphData | null

  // Report
  report: string | null
  reportAiMode: string | null

  // Chat
  chatMessages: ChatMessage[]

  // UI state
  isLoading: boolean
  loadingMessage: string
  error: string | null
  currentPage: Page

  // Actions
  setAiMode: (mode: 'stub' | 'live' | null) => void
  setAnalysisResult: (result: AnalysisResult) => void
  setGraphData: (data: GraphData) => void
  setReport: (report: string, mode: string) => void
  addChatMessage: (msg: ChatMessage) => void
  clearChat: () => void
  setLoading: (loading: boolean, message?: string) => void
  setError: (error: string | null) => void
  setCurrentPage: (page: Page) => void
  reset: () => void
}

export const useAnalysisStore = create<AnalysisStore>((set) => ({
  // Initial state
  sessionId: null,
  aiMode: null,
  analysisResult: null,
  graphData: null,
  report: null,
  reportAiMode: null,
  chatMessages: [],
  isLoading: false,
  loadingMessage: '',
  error: null,
  currentPage: 'log-analysis',

  // Actions
  setAiMode: (aiMode) => set({ aiMode }),

  setAnalysisResult: (result) =>
    set((state) => ({
      analysisResult: result,
      sessionId: result.session_id,
      ...(state.sessionId !== result.session_id
        ? { report: null, reportAiMode: null, chatMessages: [] }
        : {}),
    })),

  setGraphData: (data) => set({ graphData: data }),

  setReport: (report, mode) => set({ report, reportAiMode: mode }),

  addChatMessage: (msg) =>
    set((state) => ({ chatMessages: [...state.chatMessages, msg] })),

  clearChat: () => set({ chatMessages: [] }),

  setLoading: (loading, message = '') =>
    set({ isLoading: loading, loadingMessage: message }),

  setError: (error) => set({ error }),

  setCurrentPage: (page) => set({ currentPage: page }),

  reset: () =>
    set({
      sessionId: null,
      analysisResult: null,
      graphData: null,
      report: null,
      reportAiMode: null,
      chatMessages: [],
      isLoading: false,
      loadingMessage: '',
      error: null,
      currentPage: 'log-analysis',
    }),
}))
