import { useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  ArrowUpDown,
  Bot,
  FileLock2,
  GitCompareArrows,
  ScanSearch,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Workflow,
  X,
  Zap,
} from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import type { Ecosystem, PolicyAction, ScanRecord } from '../types/shadowtrace';
import type { ShieldToggles } from './AiSecurityChat';
import { AnimatedNumber, AnimatedScaleBar, EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';

type SortKey = 'date' | 'pMalicious' | 'impact' | 'composite' | 'latency';

interface ScansOverviewProps {
  scans: ScanRecord[];
  auditValid: boolean;
  auditCount: number;
  loading: boolean;
  shields: ShieldToggles;
  quickScanning: boolean;
  lastQuickScanAt: string | null;
  onToggleShield: (key: keyof ShieldToggles) => void;
  onRunQuickScan: () => Promise<void>;
  onSelectScan: (scan: ScanRecord) => void;
  onOpenScanner: () => void;
  onOpenAudit: () => void;
  onAskAi: (prompt?: string) => void;
}

function decisionTextClass(decision: PolicyAction): string {
  if (decision === 'BLOCK') return 'text-red-600 dark:text-red-400 font-semibold';
  if (decision === 'WARN') return 'text-amber-600 dark:text-amber-400 font-semibold';
  if (decision === 'ALLOW') return 'text-emerald-600 dark:text-emerald-400 font-semibold';
  return 'text-slate-600 dark:text-slate-400 font-semibold';
}

const SHIELD_MODULES: Array<{
  key: keyof ShieldToggles;
  title: string;
  subtitle: string;
  icon: typeof FileLock2;
}> = [
  {
    key: 'lockfileIntegrity',
    title: 'Lockfile Integrity Shield',
    subtitle: 'SHA-512 tampering & SSRF URL guard',
    icon: FileLock2,
  },
  {
    key: 'installHookGuard',
    title: 'Install-Hook Guard',
    subtitle: 'Blocks postinstall exfil & shells',
    icon: Terminal,
  },
  {
    key: 'typosquatShield',
    title: 'Typosquat & Confusion',
    subtitle: 'Homoglyph & internal namespace lock',
    icon: ShieldCheck,
  },
  {
    key: 'workflowFirewall',
    title: 'CI/CD Workflow Firewall',
    subtitle: 'Unpinned Actions & secrets guard',
    icon: Workflow,
  },
];

export function ScansOverview({
  scans,
  auditValid,
  auditCount,
  loading,
  shields,
  quickScanning,
  lastQuickScanAt,
  onToggleShield,
  onRunQuickScan,
  onSelectScan,
  onOpenScanner,
  onOpenAudit,
  onAskAi,
}: ScansOverviewProps) {
  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState<'ALL' | PolicyAction>('ALL');
  const [ecoFilter, setEcoFilter] = useState<'ALL' | Ecosystem>('ALL');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [sortKey, setSortKey] = useState<SortKey>('date');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [compareIds, setCompareIds] = useState<string[]>([]);

  const stats = useMemo(() => {
    const blocked = scans.filter((s) => s.decision === 'BLOCK').length;
    const warned = scans.filter((s) => s.decision === 'WARN').length;
    const totalDeps = scans.reduce((acc, s) => acc + s.totalDependenciesScanned, 0);
    const flaggedDeps = scans.reduce((acc, s) => acc + s.flaggedCount, 0);
    const avgLatency =
      scans.length > 0
        ? Math.round(scans.reduce((acc, s) => acc + s.durationMs, 0) / scans.length)
        : 0;
    return { blocked, warned, totalDeps, flaggedDeps, avgLatency };
  }, [scans]);

  const activeShieldCount = Object.values(shields).filter(Boolean).length;
  const protectionState: 'protected' | 'attention' | 'critical' = !auditValid
    ? 'critical'
    : activeShieldCount < 4
      ? 'attention'
      : 'protected';

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortKey(key);
      setSortDir('desc');
    }
  };

  const toggleCompare = (scanId: string) => {
    setCompareIds((prev) => {
      if (prev.includes(scanId)) return prev.filter((id) => id !== scanId);
      if (prev.length >= 2) return [prev[1], scanId];
      return [...prev, scanId];
    });
  };

  const filteredScans = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = scans.filter((s) => {
      if (decisionFilter !== 'ALL' && s.decision !== decisionFilter) return false;
      if (ecoFilter !== 'ALL' && s.ecosystem !== ecoFilter) return false;
      if (flaggedOnly && s.flaggedCount === 0) return false;
      if (!q) return true;
      return (
        s.projectName.toLowerCase().includes(q) ||
        s.prTitle.toLowerCase().includes(q) ||
        s.id.toLowerCase().includes(q) ||
        s.packages.some((p) => p.purl.toLowerCase().includes(q))
      );
    });

    const mult = sortDir === 'desc' ? -1 : 1;
    return [...list].sort((a, b) => {
      if (sortKey === 'pMalicious') return (a.maxPMalicious - b.maxPMalicious) * mult;
      if (sortKey === 'impact') return (a.blastRadius.impactScore - b.blastRadius.impactScore) * mult;
      if (sortKey === 'composite') return (a.maxCompositeRisk - b.maxCompositeRisk) * mult;
      if (sortKey === 'latency') return (a.durationMs - b.durationMs) * mult;
      return a.createdAt.localeCompare(b.createdAt) * mult;
    });
  }, [scans, search, decisionFilter, ecoFilter, flaggedOnly, sortKey, sortDir]);

  const comparedScans = useMemo(
    () =>
      compareIds
        .map((id) => scans.find((s) => s.id === id))
        .filter((s): s is ScanRecord => Boolean(s)),
    [compareIds, scans]
  );

  const renderSortIcon = (key: SortKey) => {
    if (sortKey !== key) return <ArrowUpDown className="w-3 h-3 opacity-40" />;
    return sortDir === 'desc' ? <ArrowDown className="w-3 h-3" /> : <ArrowUp className="w-3 h-3" />;
  };

  return (
    <div className="space-y-6">
      {/* Quick Heal–Style Protection Hero Banner */}
      <motion.section
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.3, ease: EASE_OUT_EXPO }}
        className="relative overflow-hidden border border-slate-200 dark:border-slate-800 rounded-2xl bg-white dark:bg-slate-900 p-6"
      >
        {quickScanning && (
          <div className="absolute top-0 inset-x-0 h-1 bg-emerald-100 dark:bg-emerald-950 overflow-hidden" aria-hidden="true">
            <div className="h-full w-1/3 bg-emerald-600 dark:bg-emerald-400 st-scan-sweep" />
          </div>
        )}

        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="flex items-start sm:items-center gap-5">
            {/* Animated Quick Heal Shield Emblem */}
            <motion.div
              animate={quickScanning ? { scale: [1, 1.05, 1] } : { scale: 1 }}
              transition={quickScanning ? { duration: 1.1, repeat: Infinity } : SPRING_SNAPPY}
              className={`w-16 h-16 rounded-2xl flex items-center justify-center shrink-0 border ${
                protectionState === 'protected'
                  ? 'bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-800 text-emerald-600 dark:text-emerald-400'
                  : protectionState === 'critical'
                    ? 'bg-red-50 dark:bg-red-950/50 border-red-200 dark:border-red-800 text-red-600 dark:text-red-400'
                    : 'bg-amber-50 dark:bg-amber-950/50 border-amber-200 dark:border-amber-800 text-amber-600 dark:text-amber-400'
              }`}
            >
              {protectionState === 'protected' ? (
                <ShieldCheck className="w-9 h-9" strokeWidth={1.8} />
              ) : (
                <ShieldAlert className="w-9 h-9" strokeWidth={1.8} />
              )}
            </motion.div>

            <div className="space-y-1">
              <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                {protectionState === 'protected'
                  ? 'Real-Time Supply-Chain Shield Active'
                  : protectionState === 'critical'
                    ? 'Integrity Warning · Immediate Action Recommended'
                    : `${4 - activeShieldCount} Protection Module${4 - activeShieldCount === 1 ? '' : 's'} Paused`}
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                {protectionState === 'protected'
                  ? 'Your Repositories Are Protected'
                  : protectionState === 'critical'
                    ? 'Audit Chain Tampering Detected'
                    : 'Protection Partially Enabled'}
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                {activeShieldCount}/4 shields on · {stats.blocked} threats quarantined · {auditCount} verified blocks
                {lastQuickScanAt ? ` · Last quick check ${lastQuickScanAt}` : ''}
              </p>
            </div>
          </div>

          {/* Quick Heal–style Primary Action Bar */}
          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <motion.button
              type="button"
              whileHover={{ y: -1 }}
              whileTap={{ scale: 0.97 }}
              transition={SPRING_SNAPPY}
              disabled={quickScanning}
              onClick={() => void onRunQuickScan()}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-xs font-semibold bg-emerald-600 text-white hover:bg-emerald-700 disabled:opacity-60 transition-colors whitespace-nowrap"
            >
              <Zap className="w-4 h-4" />
              {quickScanning ? 'Running Quick Scan...' : 'Quick Scan Now'}
            </motion.button>

            <motion.button
              type="button"
              whileHover={{ y: -1 }}
              whileTap={{ scale: 0.97 }}
              transition={SPRING_SNAPPY}
              onClick={onOpenScanner}
              className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
            >
              <ScanSearch className="w-3.5 h-3.5" />
              Custom File Scan
            </motion.button>

            <motion.button
              type="button"
              whileHover={{ y: -1 }}
              whileTap={{ scale: 0.97 }}
              transition={SPRING_SNAPPY}
              onClick={() =>
                onAskAi('Give me a quick protection health check and explain the top blocked threat right now.')
              }
              className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl text-xs font-medium border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-800 dark:text-slate-200 hover:border-emerald-600 dark:hover:border-emerald-500 transition-colors whitespace-nowrap"
            >
              <Bot className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
              Ask AI Advisor
            </motion.button>
          </div>
        </div>
      </motion.section>

      {/* Quick Heal–Style 4 Real-Time Protection Module Switches */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {SHIELD_MODULES.map((mod) => {
          const Icon = mod.icon;
          const enabled = shields[mod.key];
          return (
            <div
              key={mod.key}
              className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-4 flex items-center justify-between gap-3"
            >
              <div className="flex items-start gap-3 min-w-0">
                <div
                  className={`p-2 rounded-lg shrink-0 transition-colors ${
                    enabled
                      ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-600 dark:text-emerald-400'
                      : 'bg-slate-100 dark:bg-slate-800 text-slate-400'
                  }`}
                >
                  <Icon className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {mod.title}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                    {mod.subtitle}
                  </div>
                </div>
              </div>

              <button
                type="button"
                role="switch"
                aria-checked={enabled}
                aria-label={`Toggle ${mod.title}`}
                onClick={() => onToggleShield(mod.key)}
                className={`relative w-10 h-5.5 rounded-full transition-colors shrink-0 p-0.5 ${
                  enabled ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <motion.span
                  layout
                  transition={SPRING_SNAPPY}
                  className={`block w-4.5 h-4.5 rounded-full bg-white shadow-xs ${
                    enabled ? 'ml-auto' : 'mr-auto'
                  }`}
                />
              </button>
            </div>
          );
        })}
      </div>

      {/* Interactive Click-to-Filter KPI Row */}
      <motion.div
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.34, ease: EASE_OUT_EXPO }}
        className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800 overflow-hidden"
      >
        <motion.button
          type="button"
          whileHover={{ y: -1 }}
          whileTap={{ scale: 0.985 }}
          transition={SPRING_SNAPPY}
          onClick={() => {
            setFlaggedOnly(false);
            setDecisionFilter((curr) => (curr === 'BLOCK' ? 'ALL' : 'BLOCK'));
          }}
          className={`relative p-5 text-left transition-colors ${
            decisionFilter === 'BLOCK'
              ? 'bg-red-50/70 dark:bg-red-950/25'
              : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
          }`}
        >
          {decisionFilter === 'BLOCK' && (
            <motion.span
              layoutId="kpi-active-indicator"
              transition={SPRING_SNAPPY}
              className="absolute bottom-0 inset-x-0 h-0.5 bg-red-600 dark:bg-red-400"
              aria-hidden="true"
            />
          )}
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Quarantined / Blocked PRs</span>
            <span className="font-mono text-[10px] text-slate-400">
              {decisionFilter === 'BLOCK' ? 'Active filter' : 'Click to filter'}
            </span>
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-semibold text-red-600 dark:text-red-400">
              <AnimatedNumber value={stats.blocked} />
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {stats.warned} warned · exit 20/10
            </span>
          </div>
        </motion.button>

        <motion.button
          type="button"
          whileHover={{ y: -1 }}
          whileTap={{ scale: 0.985 }}
          transition={SPRING_SNAPPY}
          onClick={() => {
            setDecisionFilter('ALL');
            setFlaggedOnly((v) => !v);
          }}
          className={`relative p-5 text-left transition-colors ${
            flaggedOnly
              ? 'bg-slate-100/80 dark:bg-slate-800/60'
              : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
          }`}
        >
          {flaggedOnly && (
            <motion.span
              layoutId="kpi-active-indicator"
              transition={SPRING_SNAPPY}
              className="absolute bottom-0 inset-x-0 h-0.5 bg-slate-900 dark:bg-slate-100"
              aria-hidden="true"
            />
          )}
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Flagged Artifacts</span>
            <span className="font-mono text-[10px] text-slate-400">
              {flaggedOnly ? 'Flagged only' : 'Click to filter'}
            </span>
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100">
              <AnimatedNumber value={stats.flaggedDeps} />
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              of <AnimatedNumber value={stats.totalDeps} /> scanned deps
            </span>
          </div>
        </motion.button>

        <motion.button
          type="button"
          whileHover={{ y: -1 }}
          whileTap={{ scale: 0.985 }}
          transition={SPRING_SNAPPY}
          onClick={onOpenScanner}
          className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
        >
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Avg Scan Latency</span>
            <span className="font-mono text-[10px] text-slate-400">Open scanner</span>
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100">
              <AnimatedNumber value={stats.avgLatency} suffix=" ms" />
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              100% static AST coverage
            </span>
          </div>
        </motion.button>

        <motion.button
          type="button"
          whileHover={{ y: -1 }}
          whileTap={{ scale: 0.985 }}
          transition={SPRING_SNAPPY}
          onClick={onOpenAudit}
          className="p-5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
        >
          <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Audit Chain Integrity</span>
            <span className="font-mono text-[10px] text-slate-400">Inspect chain</span>
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span
              className={`font-mono text-2xl font-semibold tabular-nums ${
                auditValid
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-red-600 dark:text-red-400'
              }`}
            >
              {auditValid ? 'Verified' : 'Broken'}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              <AnimatedNumber value={auditCount} /> SHA-256 blocks
            </span>
          </div>
        </motion.button>
      </motion.div>

      {/* Head-to-Head Scan Comparison Drawer (when 2 scans checked) */}
      <AnimatePresence>
        {comparedScans.length === 2 && (
          <motion.div
            initial={{ opacity: 0, y: -8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -6 }}
            transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
            className="border border-slate-900 dark:border-slate-200 rounded-xl bg-white dark:bg-slate-900 p-5 space-y-4"
          >
            <div className="flex items-center justify-between gap-4 border-b border-slate-100 dark:border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                <GitCompareArrows className="w-4 h-4" />
                <span>Side-by-Side Scan Risk Comparison</span>
              </div>
              <button
                type="button"
                onClick={() => setCompareIds([])}
                className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              >
                <X className="w-3.5 h-3.5" />
                Clear
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {comparedScans.map((sc) => {
                const primary = sc.packages[0];
                const caps = Array.from(new Set(sc.packages.flatMap((p) => p.capabilities.map((c) => c.tag))));
                return (
                  <div
                    key={sc.id}
                    className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950 space-y-3"
                  >
                    <div className="flex items-baseline justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => onSelectScan(sc)}
                        className="text-sm font-semibold text-slate-900 dark:text-slate-100 hover:underline text-left truncate"
                      >
                        {sc.projectName} {sc.prNumber ? `#${sc.prNumber}` : ''}
                      </button>
                      <span className={`font-mono text-xs ${decisionTextClass(sc.decision)}`}>
                        {sc.decision} · exit {sc.exitCode}
                      </span>
                    </div>
                    <div className="grid grid-cols-3 gap-3 font-mono text-xs tabular-nums">
                      <div className="space-y-1">
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">P(malicious)</div>
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          <AnimatedNumber value={sc.maxPMalicious * 100} decimals={1} suffix="%" />
                        </div>
                        <AnimatedScaleBar
                          pct={sc.maxPMalicious * 100}
                          barClassName={
                            sc.maxPMalicious >= 0.72
                              ? 'bg-red-500 dark:bg-red-400'
                              : sc.maxPMalicious >= 0.35
                                ? 'bg-amber-500 dark:bg-amber-400'
                                : 'bg-emerald-500 dark:bg-emerald-400'
                          }
                        />
                      </div>
                      <div className="space-y-1">
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">Impact</div>
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          <AnimatedNumber value={sc.blastRadius.impactScore * 100} suffix="%" />
                        </div>
                        <AnimatedScaleBar
                          pct={sc.blastRadius.impactScore * 100}
                          delay={0.05}
                          barClassName="bg-slate-900 dark:bg-slate-200"
                        />
                      </div>
                      <div className="space-y-1">
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">Composite</div>
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          <AnimatedNumber value={sc.maxCompositeRisk * 100} decimals={1} suffix="%" />
                        </div>
                        <AnimatedScaleBar
                          pct={sc.maxCompositeRisk * 100}
                          delay={0.1}
                          barClassName={
                            sc.maxCompositeRisk >= 0.55
                              ? 'bg-red-500 dark:bg-red-400'
                              : 'bg-amber-500 dark:bg-amber-400'
                          }
                        />
                      </div>
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                      Primary: {primary?.purl ?? '—'} · Rules: {sc.packages.reduce((a, b) => a + b.ruleHits.length, 0)}
                    </div>
                    <div className="text-[11px] font-mono text-slate-600 dark:text-slate-300 truncate">
                      Capabilities: {caps.length > 0 ? caps.join(', ') : 'None'}
                    </div>
                  </div>
                );
              })}
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Filter & Search Toolbar */}
      <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by repository, PR title, or package purl..."
            aria-label="Filter scans"
            className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-emerald-600 dark:focus:border-emerald-500 transition-colors"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {compareIds.length === 1 && (
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
              Select 1 more scan to compare
            </span>
          )}

          <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-800">
            {(['ALL', 'BLOCK', 'WARN', 'ALLOW'] as const).map((status) => {
              const active = decisionFilter === status;
              return (
                <button
                  key={status}
                  type="button"
                  onClick={() => setDecisionFilter(status)}
                  className={`relative px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'text-slate-900 dark:text-slate-100'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="scans-decision-filter"
                      transition={SPRING_SNAPPY}
                      className="absolute inset-0 rounded-md bg-white dark:bg-slate-900 shadow-xs"
                      aria-hidden="true"
                    />
                  )}
                  <span className="relative z-10">{status === 'ALL' ? 'All Gates' : status}</span>
                </button>
              );
            })}
          </div>

          <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-800">
            {(['ALL', 'npm', 'pypi', 'github-actions'] as const).map((eco) => {
              const active = ecoFilter === eco;
              return (
                <button
                  key={eco}
                  type="button"
                  onClick={() => setEcoFilter(eco)}
                  className={`relative px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'text-slate-900 dark:text-slate-100'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="scans-eco-filter"
                      transition={SPRING_SNAPPY}
                      className="absolute inset-0 rounded-md bg-white dark:bg-slate-900 shadow-xs"
                      aria-hidden="true"
                    />
                  )}
                  <span className="relative z-10">
                    {eco === 'ALL' ? 'All' : eco === 'github-actions' ? 'Actions' : eco}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* High-Density Sortable Scans & Quarantine Ledger Table */}
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                <th className="py-3 pl-4 pr-2 w-8" title="Compare 2 scans">
                  <span className="sr-only">Compare</span>
                </th>
                <th className="py-3 px-3">Shield Verdict</th>
                <th className="py-3 px-4">
                  <button
                    type="button"
                    onClick={() => toggleSort('date')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100"
                  >
                    Project & Pull Request
                    {renderSortIcon('date')}
                  </button>
                </th>
                <th className="py-3 px-4">Primary Flagged Package</th>
                <th className="py-3 px-4 text-right">
                  <button
                    type="button"
                    onClick={() => toggleSort('pMalicious')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100"
                  >
                    P(malicious)
                    {renderSortIcon('pMalicious')}
                  </button>
                </th>
                <th className="py-3 px-4 text-right">
                  <button
                    type="button"
                    onClick={() => toggleSort('impact')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100"
                  >
                    Impact
                    {renderSortIcon('impact')}
                  </button>
                </th>
                <th className="py-3 px-4 text-right">
                  <button
                    type="button"
                    onClick={() => toggleSort('composite')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100"
                  >
                    Composite Risk
                    {renderSortIcon('composite')}
                  </button>
                </th>
                <th className="py-3 px-4 text-right">
                  <button
                    type="button"
                    onClick={() => toggleSort('latency')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100"
                  >
                    Latency
                    {renderSortIcon('latency')}
                  </button>
                </th>
                <th className="py-3 px-4 text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
              {loading ? (
                Array.from({ length: 4 }).map((_, idx) => (
                  <tr key={idx}>
                    <td className="py-3.5 px-4" colSpan={9}>
                      <div className="h-4 bg-slate-100 dark:bg-slate-800 rounded w-full st-shimmer" />
                    </td>
                  </tr>
                ))
              ) : filteredScans.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-12 px-6 text-center">
                    <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                      No matching scans found
                    </p>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                      Adjust your filter criteria or run a new live analysis on a lockfile, source snippet, or workflow.
                    </p>
                    <motion.button
                      type="button"
                      whileTap={{ scale: 0.97 }}
                      onClick={onOpenScanner}
                      className="mt-4 px-4 py-2 rounded-lg text-xs font-medium bg-emerald-600 text-white hover:bg-emerald-700 transition-colors"
                    >
                      Run Live Scan
                    </motion.button>
                  </td>
                </tr>
              ) : (
                filteredScans.map((scan, idx) => {
                  const primaryPkg = scan.packages[0];
                  const isCompared = compareIds.includes(scan.id);
                  return (
                    <motion.tr
                      key={scan.id}
                      layout="position"
                      initial={{ opacity: 0, y: 6 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{
                        layout: SPRING_SNAPPY,
                        duration: 0.22,
                        delay: Math.min(idx * 0.025, 0.16),
                        ease: EASE_OUT_EXPO,
                      }}
                      onClick={() => onSelectScan(scan)}
                      className={`group cursor-pointer transition-colors ${
                        isCompared
                          ? 'bg-slate-100/80 dark:bg-slate-800/60'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <td
                        className="py-3.5 pl-4 pr-2"
                        onClick={(e) => {
                          e.stopPropagation();
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={isCompared}
                          onChange={() => toggleCompare(scan.id)}
                          aria-label={`Select ${scan.projectName} for comparison`}
                          className="accent-emerald-600 cursor-pointer"
                        />
                      </td>

                      <td className="py-3.5 px-3 whitespace-nowrap">
                        <div className={`text-xs font-mono ${decisionTextClass(scan.decision)}`}>
                          {scan.decision}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 tabular-nums">
                          exit {scan.exitCode}
                        </div>
                      </td>

                      <td className="py-3.5 px-4 max-w-xs">
                        <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                          {scan.projectName}
                          {scan.prNumber ? (
                            <span className="ml-1.5 font-mono text-xs text-slate-500 dark:text-slate-400">
                              #{scan.prNumber}
                            </span>
                          ) : null}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                          {scan.prTitle}
                        </div>
                      </td>

                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <div className="font-mono text-xs text-slate-800 dark:text-slate-200">
                          {primaryPkg ? `${primaryPkg.name}@${primaryPkg.version}` : '—'}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                          {scan.ecosystem} · {scan.changedDependencies} changed · {scan.flaggedCount} flagged
                        </div>
                      </td>

                      <td className="py-3.5 px-4 text-right font-mono text-xs tabular-nums whitespace-nowrap">
                        <span
                          className={
                            scan.maxPMalicious >= 0.72
                              ? 'text-red-600 dark:text-red-400 font-semibold'
                              : scan.maxPMalicious >= 0.35
                                ? 'text-amber-600 dark:text-amber-400 font-semibold'
                                : 'text-slate-700 dark:text-slate-300'
                          }
                        >
                          {(scan.maxPMalicious * 100).toFixed(1)}%
                        </span>
                      </td>

                      <td className="py-3.5 px-4 text-right font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {(scan.blastRadius.impactScore * 100).toFixed(0)}%
                      </td>

                      <td className="py-3.5 px-4 text-right font-mono text-xs tabular-nums font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {(scan.maxCompositeRisk * 100).toFixed(1)}%
                      </td>

                      <td className="py-3.5 px-4 text-right font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {scan.durationMs} ms
                      </td>

                      <td className="py-3.5 px-4 text-right whitespace-nowrap">
                        <span className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 dark:text-slate-300">
                          Evidence
                          <ArrowRight className="w-3.5 h-3.5 transition-transform duration-150 group-hover:translate-x-0.5" />
                        </span>
                      </td>
                    </motion.tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
