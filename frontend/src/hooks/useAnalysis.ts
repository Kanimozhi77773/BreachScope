import { api } from '../api/client'
import { useAnalysisStore } from '../store/analysisStore'

export function useAnalysis() {
  const store = useAnalysisStore()

  async function loadSample() {
    store.setLoading(true, 'Loading synthetic dataset...')
    store.setError(null)
    try {
      const result = await api.loadSample()
      store.setAnalysisResult(result)
      const graphData = await api.getGraph(result.session_id)
      store.setGraphData(graphData)
    } catch (e) {
      store.setError(e instanceof Error ? e.message : String(e))
    } finally {
      store.setLoading(false)
    }
  }

  async function uploadFile(file: File) {
    store.setLoading(true, 'Uploading and parsing logs...')
    store.setError(null)
    try {
      const uploadResult = await api.upload(file)
      store.setLoading(true, 'Running threat analysis...')
      const analysisResult = await api.analyse(uploadResult.session_id)
      store.setAnalysisResult(analysisResult)
      const graphData = await api.getGraph(analysisResult.session_id)
      store.setGraphData(graphData)
    } catch (e) {
      store.setError(e instanceof Error ? e.message : String(e))
    } finally {
      store.setLoading(false)
    }
  }

  return { loadSample, uploadFile }
}
