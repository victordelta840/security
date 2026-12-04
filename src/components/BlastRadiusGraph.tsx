import { useEffect, useMemo, useRef, useState } from 'react';
import { Download, Gauge, Minus, Plus, RotateCcw } from 'lucide-react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { shadowtraceApi } from '../api/client';
import { computeBlastRadius } from '../engine/graph';
import { DEFAULT_POLICY } from '../engine/seed';
import type { GraphBenchmarkRow, GraphNode, PolicyConfig, ScanRecord } from '../types/shadowtrace';
import { AnimatedNumber, EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';

interface BlastRadiusGraphProps {
  scans: ScanRecord[];
  selectedScan: ScanRecord;
  policy?: PolicyConfig;
  onSelectScanId: (id: string) => void;
}

const LAYER_LABELS: Record<number, string> = {
  0: 'Projects & Workflows',
  1: 'Application Modules',
  2: 'Direct Dependencies',
  3: 'Transitive Packages',
  4: 'Findings & Maintainers',
};

function nodeStrokeColor(node: GraphNode, isHighlighted: boolean, isSelected: boolean): string {
  if (isSelected) return '#0f172a';
  if (node.riskBand === 'CRITICAL') return '#dc2626';
  if (node.riskBand === 'HIGH' || node.riskBand === 'MEDIUM') return '#d97706';
  if (isHighlighted) return '#dc2626';
  return '#cbd5e1';
}

export function BlastRadiusGraph({
  scans,
  selectedScan,
  policy = DEFAULT_POLICY,
  onSelectScanId,
}: BlastRadiusGraphProps) {
  const prefersReduced = useReducedMotion();
  const [pathFocus, setPathFocus] = useState<'highest' | 'shortest' | 'all'>('highest');
  const [focusedPathId, setFocusedPathId] = useState<string | null>(null);
  const [depthCap, setDepthCap] = useState<number>(6);
  const [zoom, setZoom] = useState<number>(1);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [nodeOverrides, setNodeOverrides] = useState<
    Record<string, { criticality: number; internetFacing: boolean; handlesSecrets: boolean }>
  >({});
  const [benchmarks, setBenchmarks] = useState<GraphBenchmarkRow[] | null>(null);
  const [benchRunning, setBenchRunning] = useState(false);
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const dragState = useRef<{ active: boolean; startX: number; startY: number; scrollLeft: number; scrollTop: number }>({
    active: false,
    startX: 0,
    startY: 0,
    scrollLeft: 0,
    scrollTop: 0,
  });

  useEffect(() => {
    setNodeOverrides({});
    setFocusedPathId(null);
    setSelectedNodeId(null);
  }, [selectedScan.id]);

  const hasSimulation = Object.keys(nodeOverrides).length > 0;

  // Live recompute blast radius whenever the user toggles What-If exposure attributes on any node
  const blast = useMemo(() => {
    const base = selectedScan.blastRadius;
    if (!hasSimulation) return base;
    const patchedNodes: GraphNode[] = base.nodes.map((node) => {
      const ov = nodeOverrides[node.id];
      if (!ov) return node;
      return {
        ...node,
        criticality: ov.criticality,
        internetFacing: ov.internetFacing,
        handlesSecrets: ov.handlesSecrets,
      };
    });
    const flaggedNode =
      patchedNodes.find((n) => n.purl === base.flaggedPurl) ??
      patchedNodes.find((n) => n.type === 'PackageVersion') ??
      patchedNodes[0];
    if (!flaggedNode) return base;
    return computeBlastRadius(
      patchedNodes,
      base.edges,
      flaggedNode.id,
      base.flaggedPurl,
      selectedScan.maxPMalicious,
      policy
    );
  }, [selectedScan, nodeOverrides, hasSimulation, policy]);

  const handleRunGraphBenchmark = async () => {
    setBenchRunning(true);
    try {
      const res = await shadowtraceApi.runGraphBenchmark();
      setBenchmarks(res.benchmarks);
    } finally {
      setBenchRunning(false);
    }
  };

  const handleExportGraphJson = () => {
    const blob = new Blob([JSON.stringify(blast, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `shadowtrace-blast-radius-${selectedScan.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const layout = useMemo(() => {
    const layers = new Map<number, GraphNode[]>();
    for (const node of blast.nodes) {
      if (node.layer > depthCap) continue;
      const list = layers.get(node.layer) ?? [];
      list.push(node);
      layers.set(node.layer, list);
    }

    const activeLayers = Array.from(layers.keys()).sort((a, b) => a - b);
    const colWidth = 220;
    const rowHeight = 112;
    const padX = 36;
    const padY = 64;

    const positions = new Map<string, { x: number; y: number; w: number; h: number }>();
    let maxRows = 1;
    for (const list of layers.values()) {
      if (list.length > maxRows) maxRows = list.length;
    }

    const svgWidth = Math.max(940, activeLayers.length * colWidth + padX * 2);
    const svgHeight = Math.max(420, maxRows * rowHeight + padY * 2);

    activeLayers.forEach((layerNum, colIdx) => {
      const list = layers.get(layerNum) ?? [];
      const totalColH = list.length * rowHeight;
      const startY = (svgHeight - totalColH) / 2 + 16;
      list.forEach((node, rowIdx) => {
        positions.set(node.id, {
          x: padX + colIdx * colWidth,
          y: startY + rowIdx * rowHeight,
          w: 176,
          h: 64,
        });
      });
    });

    return { positions, activeLayers, colWidth, padX, svgWidth, svgHeight };
  }, [blast.nodes, depthCap]);

  const activeFocusedPaths = useMemo(() => {
    if (focusedPathId) {
      const custom = blast.topPaths.find((p) => p.id === focusedPathId);
      if (custom) return [custom];
    }
    if (pathFocus === 'highest' && blast.highestImpactPath) return [blast.highestImpactPath];
    if (pathFocus === 'shortest' && blast.shortestPath) return [blast.shortestPath];
    return blast.topPaths;
  }, [blast, pathFocus, focusedPathId]);

  const highlightedNodeSet = useMemo(() => {
    const set = new Set<string>();
    activeFocusedPaths.forEach((p) => p.nodeIds.forEach((id) => set.add(id)));
    return set;
  }, [activeFocusedPaths]);

  const highlightedEdgeSet = useMemo(() => {
    const set = new Set<string>();
    for (const p of activeFocusedPaths) {
      for (let i = 0; i < p.nodeIds.length - 1; i++) {
        set.add(`${p.nodeIds[i]}->${p.nodeIds[i + 1]}`);
      }
    }
    return set;
  }, [activeFocusedPaths]);

  const inspectedNode =
    blast.nodes.find((n) => n.id === selectedNodeId) ??
    blast.nodes.find((n) => n.purl === blast.flaggedPurl) ??
    blast.nodes[0];

  const isExposureEditable =
    inspectedNode && (inspectedNode.type === 'Module' || inspectedNode.type === 'Project' || inspectedNode.type === 'Workflow');

  const updateNodeExposure = (
    node: GraphNode,
    patch: Partial<{ criticality: number; internetFacing: boolean; handlesSecrets: boolean }>
  ) => {
    setNodeOverrides((prev) => {
      const current = prev[node.id] ?? {
        criticality: node.criticality ?? 3,
        internetFacing: Boolean(node.internetFacing),
        handlesSecrets: Boolean(node.handlesSecrets),
      };
      return {
        ...prev,
        [node.id]: { ...current, ...patch },
      };
    });
  };

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Blast-Radius Dependency Graph
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Click any node to simulate exposure changes in real time, or click any attack path to isolate its flow across the graph.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            aria-label="Select scan graph"
            value={selectedScan.id}
            onChange={(e) => {
              onSelectScanId(e.target.value);
            }}
            className="px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
          >
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                {s.projectName} ({s.decision} · P={(s.maxPMalicious * 100).toFixed(0)}%)
              </option>
            ))}
          </select>

          <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-800">
            {([
              ['highest', 'Highest Impact'],
              ['shortest', 'Shortest Path'],
              ['all', 'All Paths'],
            ] as const).map(([key, label]) => {
              const active = pathFocus === key && !focusedPathId;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => {
                    setFocusedPathId(null);
                    setPathFocus(key);
                  }}
                  className={`relative px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'text-slate-900 dark:text-slate-100'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="blast-path-focus"
                      transition={SPRING_SNAPPY}
                      className="absolute inset-0 rounded-md bg-white dark:bg-slate-900 shadow-xs"
                      aria-hidden="true"
                    />
                  )}
                  <span className="relative z-10">{label}</span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Measured Risk Model Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Affected Services</div>
          <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            <AnimatedNumber value={blast.affectedProjectCount} /> projects ·{' '}
            <AnimatedNumber value={blast.affectedModuleCount} /> modules
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Attack Paths</div>
          <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            <AnimatedNumber value={blast.totalPathCount} suffix=" paths" />
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Exposure Impact {hasSimulation ? '(Simulated)' : ''}
          </div>
          <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            <AnimatedNumber value={blast.impactScore * 100} decimals={1} suffix="%" />
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Composite Risk (P × I) {hasSimulation ? '(Simulated)' : ''}
          </div>
          <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-red-600 dark:text-red-400">
            <AnimatedNumber value={blast.compositeRisk * 100} decimals={1} suffix="%" />
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Traversal Depth Cap</div>
          <div className="mt-1 flex items-center gap-2">
            <input
              type="range"
              min={2}
              max={6}
              value={depthCap}
              onChange={(e) => setDepthCap(Number(e.target.value))}
              aria-label="Graph depth cap"
              className="w-24 accent-slate-900 dark:accent-slate-100"
            />
            <span className="font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
              {depthCap} hops
            </span>
          </div>
        </div>
      </div>

      {/* Main Graph Viewport + Right Node Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        <div className="xl:col-span-8 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 flex flex-col overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div className="text-xs text-slate-500 dark:text-slate-400 font-mono truncate">
              Target: {blast.flaggedPurl}
            </div>
            <div className="flex items-center gap-1 shrink-0">
              <motion.button
                type="button"
                whileTap={{ scale: 0.97 }}
                disabled={benchRunning}
                onClick={handleRunGraphBenchmark}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 mr-1 whitespace-nowrap"
              >
                <Gauge className="w-3.5 h-3.5" />
                {benchRunning ? 'Timing...' : 'Benchmark 5k'}
              </motion.button>
              <button
                type="button"
                onClick={handleExportGraphJson}
                aria-label="Export graph JSON"
                className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 mr-1"
              >
                <Download className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.1).toFixed(1))))}
                aria-label="Zoom out"
                className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <Minus className="w-3.5 h-3.5" />
              </button>
              <span className="px-2 font-mono text-xs tabular-nums text-slate-600 dark:text-slate-300">
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(1.4, Number((z + 0.1).toFixed(1))))}
                aria-label="Zoom in"
                className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <Plus className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setZoom(1)}
                aria-label="Reset zoom"
                className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 ml-1"
              >
                <RotateCcw className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          <AnimatePresence>
            {benchmarks && (
              <motion.div
                initial={{ opacity: 0, y: -6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6 }}
                transition={{ duration: 0.22, ease: EASE_OUT_EXPO }}
                className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/80 flex flex-wrap items-center justify-between gap-3 text-xs font-mono tabular-nums"
              >
                <span className="text-slate-500 dark:text-slate-400">Synthetic DAG Traversal:</span>
                <div className="flex flex-wrap items-center gap-4 text-slate-800 dark:text-slate-200">
                  {benchmarks.map((b) => (
                    <span key={b.nodeCount}>
                      {b.nodeCount.toLocaleString()} nodes ({b.edgeCount.toLocaleString()} edges): p50={b.p50Ms}ms · p95={b.p95Ms}ms
                    </span>
                  ))}
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          <div
            ref={scrollContainerRef}
            onWheel={(e) => {
              if (e.ctrlKey || e.metaKey) {
                e.preventDefault();
                setZoom((z) =>
                  Number(Math.min(1.4, Math.max(0.7, z + (e.deltaY < 0 ? 0.1 : -0.1))).toFixed(1))
                );
              }
            }}
            onMouseDown={(e) => {
              const el = scrollContainerRef.current;
              if (!el) return;
              dragState.current = {
                active: true,
                startX: e.clientX,
                startY: e.clientY,
                scrollLeft: el.scrollLeft,
                scrollTop: el.scrollTop,
              };
            }}
            onMouseMove={(e) => {
              if (!dragState.current.active || !scrollContainerRef.current) return;
              scrollContainerRef.current.scrollLeft =
                dragState.current.scrollLeft - (e.clientX - dragState.current.startX);
              scrollContainerRef.current.scrollTop =
                dragState.current.scrollTop - (e.clientY - dragState.current.startY);
            }}
            onMouseUp={() => {
              dragState.current.active = false;
            }}
            onMouseLeave={() => {
              dragState.current.active = false;
            }}
            className="overflow-auto flex-1 bg-slate-50/50 dark:bg-slate-950/60 p-4 cursor-grab active:cursor-grabbing"
          >
            <svg
              key={`${selectedScan.id}-${depthCap}`}
              width={layout.svgWidth * zoom}
              height={layout.svgHeight * zoom}
              viewBox={`0 0 ${layout.svgWidth} ${layout.svgHeight}`}
              className="block"
              role="img"
              aria-label="Interactive blast radius dependency graph"
            >
              <defs>
                <marker
                  id="arrow-default"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8" />
                </marker>
                <marker
                  id="arrow-alert"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626" />
                </marker>
              </defs>

              {/* Column Headers */}
              {layout.activeLayers.map((layerNum, idx) => (
                <text
                  key={`hdr-${layerNum}`}
                  x={layout.padX + idx * layout.colWidth + 4}
                  y={28}
                  className="fill-slate-500 dark:fill-slate-400 text-[11px] font-medium"
                >
                  {LAYER_LABELS[layerNum] ?? `Layer ${layerNum}`}
                </text>
              ))}

              {/* Edges + Live Animated Threat-Flow Packets */}
              {blast.edges.map((edge, edgeIdx) => {
                const src = layout.positions.get(edge.source);
                const tgt = layout.positions.get(edge.target);
                if (!src || !tgt) return null;

                const isAttackEdge = highlightedEdgeSet.has(`${edge.source}->${edge.target}`);
                const x1 = src.x + src.w;
                const y1 = src.y + src.h / 2;
                const x2 = tgt.x;
                const y2 = tgt.y + tgt.h / 2;
                const midX = (x1 + x2) / 2;
                const dPath = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;

                return (
                  <g key={edge.id}>
                    <motion.path
                      d={dPath}
                      fill="none"
                      stroke={isAttackEdge ? '#dc2626' : '#94a3b8'}
                      strokeOpacity={isAttackEdge ? 0.35 : 0.38}
                      strokeWidth={isAttackEdge ? 2.2 : 1.25}
                      strokeDasharray={edge.type === 'FLAGGED_BY' || edge.type === 'MAINTAINED_BY' ? '4 3' : undefined}
                      markerEnd={isAttackEdge ? 'url(#arrow-alert)' : 'url(#arrow-default)'}
                      initial={{ pathLength: 0, opacity: 0 }}
                      animate={{ pathLength: 1, opacity: 1 }}
                      transition={{ duration: 0.45, delay: Math.min(edgeIdx * 0.04, 0.3), ease: EASE_OUT_EXPO }}
                    />
                    {isAttackEdge && (
                      <>
                        <path
                          d={dPath}
                          fill="none"
                          stroke="#dc2626"
                          strokeWidth={2.2}
                          strokeLinecap="round"
                          className="st-attack-flow"
                        />
                        {!prefersReduced && (
                          <circle r={3.2} fill="#dc2626">
                            <animateMotion
                              dur="1.8s"
                              repeatCount="indefinite"
                              begin={`${(edgeIdx % 4) * 0.25}s`}
                              path={dPath}
                            />
                          </circle>
                        )}
                      </>
                    )}
                    <text
                      x={midX}
                      y={(y1 + y2) / 2 - 6}
                      textAnchor="middle"
                      className={`text-[9px] font-mono ${
                        isAttackEdge
                          ? 'fill-red-600 dark:fill-red-400 font-semibold'
                          : 'fill-slate-400 dark:fill-slate-500'
                      }`}
                    >
                      {edge.type}
                    </text>
                  </g>
                );
              })}

              {/* Staggered Layer Nodes */}
              {blast.nodes.map((node) => {
                const pos = layout.positions.get(node.id);
                if (!pos) return null;
                const isHighlighted = highlightedNodeSet.has(node.id);
                const isSelected = inspectedNode?.id === node.id;
                const stroke = nodeStrokeColor(node, isHighlighted, isSelected);
                const dimmed = focusedPathId !== null && !isHighlighted && !isSelected;

                return (
                  <g
                    key={node.id}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    onClick={() => setSelectedNodeId(node.id)}
                    className="cursor-pointer"
                  >
                    <motion.g
                      initial={{ opacity: 0, scale: 0.94 }}
                      animate={{ opacity: dimmed ? 0.45 : 1, scale: 1 }}
                      whileHover={{ scale: 1.025 }}
                      whileTap={{ scale: 0.985 }}
                      transition={{ duration: 0.25, delay: node.layer * 0.04, ease: EASE_OUT_EXPO }}
                      style={{ transformOrigin: `${pos.w / 2}px ${pos.h / 2}px` }}
                    >
                      {isSelected && (
                        <motion.rect
                          x={-4}
                          y={-4}
                          width={pos.w + 8}
                          height={pos.h + 8}
                          rx={11}
                          fill="none"
                          stroke={node.riskBand === 'CRITICAL' ? '#dc2626' : '#0f172a'}
                          strokeOpacity={0.35}
                          strokeWidth={1.5}
                          strokeDasharray="4 3"
                          initial={{ opacity: 0, scale: 0.96 }}
                          animate={{ opacity: 1, scale: 1 }}
                          transition={SPRING_SNAPPY}
                        />
                      )}
                      <rect
                        width={pos.w}
                        height={pos.h}
                        rx={8}
                        className="fill-white dark:fill-slate-900"
                        stroke={stroke}
                        strokeWidth={isSelected ? 2.2 : isHighlighted ? 1.75 : 1}
                      />
                      <text
                        x={12}
                        y={19}
                        className="fill-slate-500 dark:fill-slate-400 text-[10px] font-mono"
                      >
                        {node.type}
                        {node.criticality ? ` · C${node.criticality}` : ''}
                        {node.pMalicious !== undefined ? ` · ${(node.pMalicious * 100).toFixed(0)}%` : ''}
                      </text>
                      <text
                        x={12}
                        y={37}
                        className="fill-slate-900 dark:fill-slate-100 text-[12px] font-semibold"
                      >
                        {node.label.length > 22 ? `${node.label.slice(0, 21)}…` : node.label}
                      </text>
                      <text
                        x={12}
                        y={53}
                        className="fill-slate-500 dark:fill-slate-400 text-[10px]"
                      >
                        {(node.sublabel ?? '').length > 26
                          ? `${(node.sublabel ?? '').slice(0, 25)}…`
                          : node.sublabel ?? ''}
                      </text>
                    </motion.g>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Right Panel: Interactive Node Exposure What-If Inspector + Clickable Attack Paths */}
        <div className="xl:col-span-4 flex flex-col gap-6">
          <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 overflow-hidden">
            <AnimatePresence mode="wait">
              <motion.div
                key={inspectedNode?.id ?? 'none'}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.18, ease: EASE_OUT_EXPO }}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                    Selected Node · {inspectedNode?.type ?? 'None'}
                  </div>
                  {hasSimulation && (
                    <button
                      type="button"
                      onClick={() => setNodeOverrides({})}
                      className="text-[11px] font-mono text-amber-600 dark:text-amber-400 hover:underline"
                    >
                      Reset What-If
                    </button>
                  )}
                </div>
                <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100 break-words">
                  {inspectedNode?.label ?? 'Click a node to inspect'}
                </h2>
                {inspectedNode?.sublabel && (
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    {inspectedNode.sublabel}
                  </p>
                )}

                {inspectedNode && (
                  <div className="mt-4 pt-4 border-t border-slate-100 dark:border-slate-800 space-y-3 text-xs">
                    {inspectedNode.purl && (
                      <div className="flex justify-between gap-3">
                        <span className="text-slate-500 dark:text-slate-400">Package URL</span>
                        <span className="font-mono text-slate-900 dark:text-slate-100 text-right break-all">
                          {inspectedNode.purl}
                        </span>
                      </div>
                    )}

                    {isExposureEditable ? (
                      <div className="space-y-3 pt-1">
                        <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          Interactive Exposure What-If Simulator
                        </div>
                        <label className="block space-y-1">
                          <div className="flex justify-between">
                            <span className="text-slate-600 dark:text-slate-300">Business Criticality</span>
                            <span className="font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                              {inspectedNode.criticality ?? 3} / 5
                            </span>
                          </div>
                          <input
                            type="range"
                            min={1}
                            max={5}
                            value={inspectedNode.criticality ?? 3}
                            onChange={(e) =>
                              updateNodeExposure(inspectedNode, { criticality: Number(e.target.value) })
                            }
                            className="w-full accent-slate-900 dark:accent-slate-100"
                          />
                        </label>
                        <div className="flex items-center justify-between gap-3">
                          <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                            <input
                              type="checkbox"
                              checked={Boolean(inspectedNode.internetFacing)}
                              onChange={(e) =>
                                updateNodeExposure(inspectedNode, { internetFacing: e.target.checked })
                              }
                              className="accent-slate-900 dark:accent-slate-100"
                            />
                            <span>Internet Facing</span>
                          </label>
                          <label className="inline-flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                            <input
                              type="checkbox"
                              checked={Boolean(inspectedNode.handlesSecrets)}
                              onChange={(e) =>
                                updateNodeExposure(inspectedNode, { handlesSecrets: e.target.checked })
                              }
                              className="accent-slate-900 dark:accent-slate-100"
                            />
                            <span>Handles Secrets</span>
                          </label>
                        </div>
                      </div>
                    ) : (
                      <>
                        {inspectedNode.pMalicious !== undefined && (
                          <div className="flex justify-between gap-3">
                            <span className="text-slate-500 dark:text-slate-400">Calibrated P(malicious)</span>
                            <span className="font-mono tabular-nums font-semibold text-red-600 dark:text-red-400">
                              {(inspectedNode.pMalicious * 100).toFixed(1)}% ({inspectedNode.riskBand})
                            </span>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}
              </motion.div>
            </AnimatePresence>
          </div>

          <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 flex-1">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Interactive Attack Paths
              </h2>
              {focusedPathId && (
                <button
                  type="button"
                  onClick={() => setFocusedPathId(null)}
                  className="text-[11px] font-mono text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 underline"
                >
                  Show default
                </button>
              )}
            </div>
            {blast.hardOverrideTriggered && blast.hardOverrideReason && (
              <p className="mt-2 text-xs text-red-600 dark:text-red-400 leading-relaxed">
                {blast.hardOverrideReason}
              </p>
            )}
            <div className="mt-3 space-y-2">
              {blast.topPaths.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  No upstream attack paths reach this package.
                </p>
              ) : (
                blast.topPaths.map((p, idx) => {
                  const isFocused = focusedPathId === p.id;
                  return (
                    <motion.button
                      key={p.id}
                      type="button"
                      initial={{ opacity: 0, x: -6 }}
                      animate={{ opacity: 1, x: 0 }}
                      whileHover={{ x: 3 }}
                      whileTap={{ scale: 0.99 }}
                      transition={{ duration: 0.22, delay: idx * 0.04, ease: EASE_OUT_EXPO }}
                      onClick={() => setFocusedPathId((curr) => (curr === p.id ? null : p.id))}
                      className={`w-full text-left p-3 rounded-lg border transition-colors ${
                        isFocused
                          ? 'border-red-500 dark:border-red-400 bg-red-50/50 dark:bg-red-950/20'
                          : 'border-slate-200 dark:border-slate-800 hover:border-slate-400 dark:hover:border-slate-600'
                      }`}
                    >
                      <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-slate-400">
                        <span>
                          {p.isHighestImpact ? 'Highest Impact' : p.isShortest ? 'Shortest Path' : 'Path'} · {p.length} hops
                        </span>
                        <span className="tabular-nums text-slate-900 dark:text-slate-100 font-semibold">
                          impact {(p.impactScore * 100).toFixed(0)}%
                        </span>
                      </div>
                      <p className="mt-1 font-mono text-xs text-slate-800 dark:text-slate-200 leading-relaxed break-words">
                        {p.narrative}
                      </p>
                    </motion.button>
                  );
                })
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
