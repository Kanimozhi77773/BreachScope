import { useCallback, useEffect, useMemo, useState } from 'react'
import ReactFlow, {
  Background,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  BackgroundVariant,
  useNodesState,
  useEdgesState,
  type NodeTypes,
  type Node,
  type Edge,
} from 'reactflow'
import 'reactflow/dist/style.css'
import { Shield, User, Database } from 'lucide-react'
import { useAnalysisStore } from '../../store/analysisStore'
import { EmptyState } from '../shared/EmptyState'
import { LoadingSkeleton } from '../shared/LoadingSkeleton'

// ─── Custom node components ───────────────────────────────────────────────────

interface NodeData {
  label: string
  nodeType: string
  eventCount?: number
  alertCount?: number
}

function IpNode({ data, selected }: { data: NodeData; selected: boolean }) {
  return (
    <div
      className={[
        'px-3 py-2.5 rounded-lg border min-w-[130px] text-center transition-all relative',
        selected
          ? 'border-red-400 bg-red-500/20 shadow-[0_0_12px_rgba(239,68,68,0.4)]'
          : 'border-red-500/40 bg-red-500/10 hover:border-red-500/60',
      ].join(' ')}
    >
      <Handle type="target" position={Position.Top} className="!w-2 !h-2 !bg-red-400/60 !border-0" />
      <div className="flex items-center justify-center gap-1.5 mb-1">
        <Shield className="w-3 h-3 text-red-400" />
        <span className="text-[10px] text-red-400/70 uppercase tracking-wider font-mono">IP</span>
      </div>
      <p className="text-xs font-mono text-white/90 font-semibold">{data.label}</p>
      {(data.eventCount !== undefined || data.alertCount !== undefined) && (
        <div className="flex justify-center gap-2 mt-1">
          {data.eventCount !== undefined && (
            <span className="text-[9px] text-white/40">{data.eventCount}ev</span>
          )}
          {data.alertCount !== undefined && data.alertCount > 0 && (
            <span className="text-[9px] text-red-400/70">{data.alertCount}al</span>
          )}
        </div>
      )}
      <Handle type="source" position={Position.Bottom} className="!w-2 !h-2 !bg-red-400/60 !border-0" />
    </div>
  )
}

function UserNode({ data, selected }: { data: NodeData; selected: boolean }) {
  return (
    <div
      className={[
        'px-3 py-2.5 rounded-full border min-w-[120px] text-center transition-all relative',
        selected
          ? 'border-blue-400 bg-blue-500/20 shadow-[0_0_12px_rgba(59,130,246,0.4)]'
          : 'border-blue-500/40 bg-blue-500/10 hover:border-blue-500/60',
      ].join(' ')}
    >
      <Handle type="target" position={Position.Top} className="!w-2 !h-2 !bg-blue-400/60 !border-0" />
      <div className="flex items-center justify-center gap-1.5 mb-1">
        <User className="w-3 h-3 text-blue-400" />
        <span className="text-[10px] text-blue-400/70 uppercase tracking-wider font-mono">User</span>
      </div>
      <p className="text-xs font-mono text-white/90 font-semibold">{data.label}</p>
      {data.eventCount !== undefined && (
        <span className="text-[9px] text-white/40">{data.eventCount}ev</span>
      )}
      <Handle type="source" position={Position.Bottom} className="!w-2 !h-2 !bg-blue-400/60 !border-0" />
    </div>
  )
}

function ResourceNode({ data, selected }: { data: NodeData; selected: boolean }) {
  return (
    <div
      className={[
        'px-3 py-2.5 rounded-lg border min-w-[130px] text-center transition-all relative',
        selected
          ? 'border-green-400 bg-green-500/20 shadow-[0_0_12px_rgba(34,197,94,0.4)]'
          : 'border-green-500/40 bg-green-500/10 hover:border-green-500/60',
      ].join(' ')}
    >
      <Handle type="target" position={Position.Top} className="!w-2 !h-2 !bg-green-400/60 !border-0" />
      <div className="flex items-center justify-center gap-1.5 mb-1">
        <Database className="w-3 h-3 text-green-400" />
        <span className="text-[10px] text-green-400/70 uppercase tracking-wider font-mono">Resource</span>
      </div>
      <p className="text-xs font-mono text-white/90 font-semibold">{data.label}</p>
      {data.eventCount !== undefined && (
        <span className="text-[9px] text-white/40">{data.eventCount}ev</span>
      )}
      <Handle type="source" position={Position.Bottom} className="!w-2 !h-2 !bg-green-400/60 !border-0" />
    </div>
  )
}

const nodeTypes: NodeTypes = {
  ip: IpNode as unknown as NodeTypes[string],
  user: UserNode as unknown as NodeTypes[string],
  resource: ResourceNode as unknown as NodeTypes[string],
}

// ─── Main component ───────────────────────────────────────────────────────────

export function AttackGraph() {
  const graphData = useAnalysisStore((s) => s.graphData)
  const analysisResult = useAnalysisStore((s) => s.analysisResult)

  const [selectedNode, setSelectedNode] = useState<Node | null>(null)

  const rawNodes = useMemo(
    () => graphData?.nodes ?? analysisResult?.graph?.nodes ?? [],
    [graphData?.nodes, analysisResult?.graph?.nodes]
  )
  const rawEdges = useMemo(
    () =>
      (graphData?.edges ?? analysisResult?.graph?.edges ?? []).map((edge) => {
        const isAlertEdge = Boolean((edge.data as { alertId?: string | null } | undefined)?.alertId)
        return {
          ...edge,
          animated: isAlertEdge,
          style: isAlertEdge
            ? { stroke: 'rgba(249, 115, 22, 0.85)', strokeWidth: 2.2 }
            : { stroke: 'rgba(0, 212, 255, 0.45)', strokeWidth: 1.5 },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: isAlertEdge ? '#f97316' : '#00d4ff',
            width: isAlertEdge ? 16 : 14,
            height: isAlertEdge ? 16 : 14,
          },
          labelStyle: isAlertEdge
            ? { fill: '#fdba74', fontSize: 10, fontWeight: 500 }
            : { fill: 'rgba(226, 232, 240, 0.75)', fontSize: 10 },
          labelBgStyle: isAlertEdge
            ? { fill: '#0d1526', fillOpacity: 0.95, stroke: 'rgba(249,115,22,0.35)', strokeWidth: 1 }
            : { fill: '#0d1526', fillOpacity: 0.9 },
          labelBgPadding: [6, 3] as [number, number],
          labelBgBorderRadius: 4,
        }
      }),
    [graphData?.edges, analysisResult?.graph?.edges]
  )

  const [nodes, setNodes, onNodesChange] = useNodesState(rawNodes as Node[])
  const [edges, setEdges, onEdgesChange] = useEdgesState(rawEdges as Edge[])

  useEffect(() => {
    setNodes(rawNodes as Node[])
    setEdges(rawEdges as Edge[])
    setSelectedNode((prev) =>
      prev && rawNodes.some((n) => n.id === prev.id) ? prev : null
    )
  }, [rawNodes, rawEdges, setNodes, setEdges])

  const onNodeClick = useCallback((_: React.MouseEvent, node: Node) => {
    setSelectedNode((prev) => (prev?.id === node.id ? null : node))
  }, [])

  if (!analysisResult) {
    return (
      <EmptyState
        title="No graph data"
        description="Load a dataset to view the attack relationship graph."
      />
    )
  }

  if (rawNodes.length === 0) {
    return <LoadingSkeleton message="Loading graph data…" />
  }

  return (
    <div className="flex h-full relative">
      {/* React Flow canvas */}
      <div className="flex-1 h-full">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={onNodeClick}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.16 }}
          minZoom={0.2}
          maxZoom={2}
          style={{ background: '#0a0f1e' }}
        >
          <Background
            variant={BackgroundVariant.Dots}
            gap={20}
            size={1}
            color="rgba(255,255,255,0.05)"
          />
          <Controls
            className="!bg-surface/95 !border !border-white/10 !rounded-lg !shadow-lg [&_button]:!bg-surface [&_button]:!border-white/10 [&_button]:!text-white/70 [&_button:hover]:!bg-white/10 [&_button:hover]:!text-white [&_svg]:!fill-current"
          />
          <MiniMap
            style={{ background: 'rgba(13,21,38,0.9)', border: '1px solid rgba(255,255,255,0.1)', borderRadius: 8 }}
            maskColor="rgba(10, 15, 30, 0.75)"
            nodeColor={(n) => {
              const t = (n.data as NodeData)?.nodeType ?? n.type
              if (t === 'ip') return '#ef4444'
              if (t === 'user') return '#3b82f6'
              return '#22c55e'
            }}
          />
        </ReactFlow>
      </div>

      {/* Node detail panel */}
      {selectedNode && (
        <div className="w-72 bg-surface border-l border-white/10 p-5 overflow-y-auto">
          <div className="flex items-center justify-between mb-4">
            <h3 className="font-semibold text-white/90">Node Details</h3>
            <button
              onClick={() => setSelectedNode(null)}
              className="text-white/40 hover:text-white/70 transition-colors text-lg leading-none"
            >
              ×
            </button>
          </div>
          <div className="space-y-3">
            <div>
              <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">ID</p>
              <p className="font-mono text-xs text-white/80 break-all">{selectedNode.id}</p>
            </div>
            <div>
              <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">Type</p>
              <p className="font-mono text-xs text-white/80 capitalize">
                {(selectedNode.data as NodeData)?.nodeType ?? selectedNode.type ?? 'unknown'}
              </p>
            </div>
            <div>
              <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">Label</p>
              <p className="font-mono text-xs text-white/80 break-all">
                {(selectedNode.data as NodeData)?.label ?? selectedNode.id}
              </p>
            </div>
            {(selectedNode.data as NodeData)?.eventCount !== undefined && (
              <div>
                <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">Events</p>
                <p className="font-mono text-sm text-accent font-semibold">
                  {(selectedNode.data as NodeData).eventCount}
                </p>
              </div>
            )}
            {(selectedNode.data as NodeData)?.alertCount !== undefined && (
              <div>
                <p className="text-[10px] text-white/40 uppercase tracking-wider mb-1">Alerts</p>
                <p className="font-mono text-sm text-red-400 font-semibold">
                  {(selectedNode.data as NodeData).alertCount}
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Legend (positioned top-left so it doesn't overlap React Flow Controls in bottom-left) */}
      <div className="absolute top-4 left-4 rounded-xl border border-white/10 bg-surface/90 backdrop-blur-sm p-3 flex flex-col gap-2 pointer-events-none">
        <p className="text-[10px] text-white/40 uppercase tracking-wider">Legend</p>
        {[
          { color: 'bg-red-500', label: 'IP Address' },
          { color: 'bg-blue-500', label: 'User' },
          { color: 'bg-green-500', label: 'Resource' },
        ].map((item) => (
          <div key={item.label} className="flex items-center gap-2">
            <span className={`w-2.5 h-2.5 rounded-full ${item.color}`} />
            <span className="text-xs text-white/60">{item.label}</span>
          </div>
        ))}
        <div className="border-t border-white/10 my-0.5" />
        <div className="flex items-center gap-2">
          <span className="w-3.5 h-0.5 bg-orange-500 rounded-full" />
          <span className="text-xs text-white/60">Alert Edge</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="w-3.5 h-0.5 bg-accent/60 rounded-full" />
          <span className="text-xs text-white/60">Normal Edge</span>
        </div>
      </div>
    </div>
  )
}
