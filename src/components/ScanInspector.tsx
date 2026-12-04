import { useEffect, useState } from 'react';
import { ArrowLeft, Bot, Check, Copy, Download, Network, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { shadowtraceApi } from '../api/client';
import type { PackageAnalysis, PolicyAction, PolicyConfig, RiskBand, ScanRecord } from '../types/shadowtrace';
import { AnimatedNumber, AnimatedScaleBar, EASE_OUT_EXPO, RiskArcGauge, SPRING_SNAPPY } from './MotionPrimitives';

interface ScanInspectorProps {
  scan: ScanRecord;
  onBack: () => void;
  onOpenBlastRadius: (scanId: string) => void;
  onScanUpdated: (updated: ScanRecord) => void;
  onScanDeleted: (scanId: string) => void;
  onPolicyUpdated: (policy: PolicyConfig, hash: string) => void;
  onAskAi?: (prompt?: string) => void;
}

function decisionColor(decision: PolicyAction): string {
  if (decision === 'BLOCK') return 'text-red-600 dark:text-red-400';
  if (decision === 'WARN') return 'text-amber-600 dark:text-amber-400';
  if (decision === 'ALLOW') return 'text-emerald-600 dark:text-emerald-400';
  return 'text-slate-600 dark:text-slate-400';
}

function bandColor(band: RiskBand): string {
  if (band === 'CRITICAL') return 'text-red-600 dark:text-red-400';
  if (band === 'HIGH') return 'text-amber-600 dark:text-amber-400';
  if (band === 'MEDIUM') return 'text-amber-600 dark:text-amber-400';
  return 'text-emerald-600 dark:text-emerald-400';
}

export function ScanInspector({
  scan,
  onBack,
  onOpenBlastRadius,
  onScanUpdated,
  onScanDeleted,
  onPolicyUpdated,
  onAskAi,
}: ScanInspectorProps) {
  const [selectedPkgIndex, setSelectedPkgIndex] = useState(0);
  const [exportFormat, setExportFormat] = useState<'pr-comment' | 'cyclonedx' | 'sarif' | null>(null);
  const [exportContent, setExportContent] = useState<string>('');
  const [exportLoading, setExportLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [copiedPin, setCopiedPin] = useState(false);
  const [reevaluating, setReevaluating] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const [allowlistOpen, setAllowlistOpen] = useState(false);
  const [allowOwner, setAllowOwner] = useState('devsecops@zeal.edu.invalid');
  const [allowReason, setAllowReason] = useState('');
  const [allowExpiry, setAllowExpiry] = useState('2027-06-30');
  const [allowBusy, setAllowBusy] = useState(false);
  const [allowError, setAllowError] = useState<string | null>(null);
  const [ruleSeverityFilter, setRuleSeverityFilter] = useState<'ALL' | RiskBand>('ALL');
  const [showAstFiles, setShowAstFiles] = useState(false);
  const [copiedRuleKey, setCopiedRuleKey] = useState<string | null>(null);

  const pkg: PackageAnalysis | undefined = scan.packages[selectedPkgIndex] ?? scan.packages[0];

  useEffect(() => {
    setSelectedPkgIndex(0);
    setExportFormat(null);
    setExportContent('');
    setConfirmDelete(false);
    setAllowlistOpen(false);
    setAllowError(null);
    setRuleSeverityFilter('ALL');
    setShowAstFiles(false);
    setCopiedRuleKey(null);
  }, [scan.id]);

  useEffect(() => {
    if (!exportFormat) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setExportFormat(null);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [exportFormat]);

  const handleReevaluate = async () => {
    setReevaluating(true);
    try {
      const { scan: updated } = await shadowtraceApi.reevaluateScan(scan.id);
      onScanUpdated(updated);
    } finally {
      setReevaluating(false);
    }
  };

  const handleOpenExport = async (format: 'pr-comment' | 'cyclonedx' | 'sarif') => {
    setExportFormat(format);
    setExportLoading(true);
    setCopied(false);
    try {
      const text = await shadowtraceApi.exportScanText(scan.id, format);
      setExportContent(text);
    } catch (err) {
      setExportContent(err instanceof Error ? err.message : 'Failed to generate export');
    } finally {
      setExportLoading(false);
    }
  };

  const handleDownloadExport = () => {
    if (!exportFormat || !exportContent) return;
    const ext = exportFormat === 'pr-comment' ? 'md' : 'json';
    const mime = exportFormat === 'pr-comment' ? 'text/markdown' : 'application/json';
    const blob = new Blob([exportContent], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `shadowtrace-${scan.id}-${exportFormat}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyExport = async () => {
    if (!exportContent) return;
    await navigator.clipboard.writeText(exportContent);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleCopyPinCommand = async (targetPkg: PackageAnalysis) => {
    const lkg = targetPkg.registry.lastKnownGoodVersion;
    if (!lkg) return;
    const cmd =
      targetPkg.ecosystem === 'pypi'
        ? `pip install "${targetPkg.name}==${lkg}" --require-hashes`
        : `npm install "${targetPkg.name}@${lkg}" --save-exact --ignore-scripts`;
    await navigator.clipboard.writeText(cmd);
    setCopiedPin(true);
    window.setTimeout(() => setCopiedPin(false), 1800);
  };

  const handleCreateAllowlist = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pkg) return;
    setAllowBusy(true);
    setAllowError(null);
    try {
      const policyRes = await shadowtraceApi.addAllowlist({
        purlPattern: pkg.purl,
        owner: allowOwner.trim(),
        justification: allowReason.trim(),
        expiresAt: allowExpiry,
      });
      onPolicyUpdated(policyRes.policy, policyRes.policyHash);
      const { scan: reevalScan } = await shadowtraceApi.reevaluateScan(scan.id);
      onScanUpdated(reevalScan);
      setAllowlistOpen(false);
      setAllowReason('');
    } catch (err) {
      setAllowError(err instanceof Error ? err.message : 'Failed to create allowlist entry');
    } finally {
      setAllowBusy(false);
    }
  };

  const handleDeleteScan = async () => {
    setDeleting(true);
    try {
      await shadowtraceApi.deleteScan(scan.id);
      onScanDeleted(scan.id);
    } finally {
      setDeleting(false);
      setConfirmDelete(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Back + Actions Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Scans
          </button>
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              {scan.projectName}
              {scan.prNumber ? ` #${scan.prNumber}` : ''}
            </h1>
            <span className={`font-mono text-sm font-semibold ${decisionColor(scan.decision)}`}>
              {scan.decision} · exit {scan.exitCode}
            </span>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 font-mono">
            {scan.repository} · {scan.branch} · {scan.commitSha.slice(0, 7)} · {scan.ecosystem} · {scan.durationMs} ms
            {scan.cacheHits !== undefined || scan.cacheMisses !== undefined
              ? ` · cache ${scan.cacheHits ?? 0} hit / ${scan.cacheMisses ?? 0} miss`
              : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={reevaluating}
            onClick={handleReevaluate}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${reevaluating ? 'animate-spin' : ''}`} />
            Re-evaluate Policy
          </button>
          <button
            type="button"
            onClick={() => onOpenBlastRadius(scan.id)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Network className="w-3.5 h-3.5" />
            Blast Radius Graph
          </button>
          {onAskAi && (
            <button
              type="button"
              onClick={() =>
                onAskAi(
                  `Explain why ${scan.projectName} (${pkg ? `${pkg.name}@${pkg.version}` : scan.id}) received ${scan.decision} (P(malicious) ${Math.round(scan.maxPMalicious * 100)}%, band ${scan.maxRiskBand}) and give me exact remediation commands to fix it.`
                )
              }
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-emerald-600 hover:bg-emerald-700 text-white transition-colors whitespace-nowrap shrink-0"
            >
              <Bot className="w-3.5 h-3.5" />
              Ask AI to Fix
            </button>
          )}
          <button
            type="button"
            onClick={() => handleOpenExport('pr-comment')}
            className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            PR Comment
          </button>
          <button
            type="button"
            onClick={() => handleOpenExport('cyclonedx')}
            className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            CycloneDX 1.5 SBOM
          </button>
          <button
            type="button"
            onClick={() => handleOpenExport('sarif')}
            className="px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            SARIF 2.1.0
          </button>
          {!confirmDelete ? (
            <button
              type="button"
              onClick={() => setConfirmDelete(true)}
              aria-label="Archive scan"
              className="p-2 rounded-lg text-xs border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-500 hover:text-red-600 dark:hover:text-red-400 transition-colors shrink-0"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          ) : (
            <div className="inline-flex items-center gap-1.5">
              <button
                type="button"
                disabled={deleting}
                onClick={handleDeleteScan}
                className="px-3 py-2 rounded-lg text-xs font-medium bg-red-600 text-white hover:bg-red-700 disabled:opacity-50 whitespace-nowrap"
              >
                {deleting ? 'Archiving...' : 'Confirm Archive'}
              </button>
              <button
                type="button"
                onClick={() => setConfirmDelete(false)}
                className="px-2 py-2 rounded-lg text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              >
                Cancel
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Inline Export Preview Panel with smooth AnimatePresence transition */}
      <AnimatePresence>
        {exportFormat && (
          <motion.div
            initial={{ opacity: 0, y: -8, scale: 0.99 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -8, scale: 0.99 }}
            transition={{ duration: 0.22, ease: EASE_OUT_EXPO }}
            className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden"
          >
            <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
              <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                Generated Artifact ·{' '}
                <span className="font-mono text-slate-500 dark:text-slate-400">
                  {exportFormat === 'cyclonedx'
                    ? 'CycloneDX 1.5 JSON SBOM'
                    : exportFormat === 'sarif'
                      ? 'SARIF 2.1.0 Report'
                      : 'GitHub PR Markdown Comment'}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleCopyExport}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
                <button
                  type="button"
                  onClick={handleDownloadExport}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 hover:opacity-90"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download
                </button>
                <button
                  type="button"
                  onClick={() => setExportFormat(null)}
                  className="px-2.5 py-1.5 rounded-md text-xs font-medium text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
                >
                  Close
                </button>
              </div>
            </div>
            <pre className="p-4 text-xs font-mono text-slate-800 dark:text-slate-200 bg-slate-50 dark:bg-slate-950 overflow-auto max-h-72 leading-relaxed">
              {exportLoading ? 'Generating artifact...' : exportContent}
            </pre>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Package Selector (if multiple packages scanned) */}
      {scan.packages.length > 1 && (
        <div className="flex items-center gap-2 overflow-x-auto pb-1">
          {scan.packages.map((item, idx) => {
            const active = idx === selectedPkgIndex;
            return (
              <button
                key={item.purl}
                type="button"
                onClick={() => setSelectedPkgIndex(idx)}
                className={`relative px-3.5 py-2 rounded-lg text-xs font-mono transition-colors whitespace-nowrap shrink-0 border ${
                  active
                    ? 'border-slate-900 dark:border-slate-100 text-white dark:text-slate-950'
                    : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:border-slate-400'
                }`}
              >
                {active && (
                  <motion.span
                    layoutId="inspector-pkg-tab"
                    transition={SPRING_SNAPPY}
                    className="absolute inset-0 rounded-lg bg-slate-900 dark:bg-slate-100"
                    aria-hidden="true"
                  />
                )}
                <span className="relative z-10">
                  {item.name}@{item.version} · {(item.ml.pMalicious * 100).toFixed(0)}%
                </span>
              </button>
            );
          })}
        </div>
      )}

      <AnimatePresence mode="wait">
      {pkg && (
        <motion.div
          key={pkg.purl}
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -4 }}
          transition={{ duration: 0.22, ease: EASE_OUT_EXPO }}
          className="space-y-6"
        >
          {/* Actionable Remediation & Attack-Path Narrative Summary */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 break-all">
                    {pkg.purl}
                  </div>
                  <h2 className="mt-1 text-lg font-semibold text-slate-900 dark:text-slate-100">
                    Hybrid Calibrated Risk Explanation
                  </h2>
                  <p className="mt-2 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                    {pkg.ml.whySummary}
                  </p>
                </div>
                <RiskArcGauge
                  pMalicious={pkg.ml.pMalicious}
                  confidenceLow={pkg.ml.confidenceLow}
                  confidenceHigh={pkg.ml.confidenceHigh}
                  band={pkg.ml.band}
                />
              </div>

              {/* 3 Sub-model scores */}
              <div className="grid grid-cols-3 gap-4 pt-3 border-t border-slate-100 dark:border-slate-800">
                <div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">Supervised Ensemble</div>
                  <div className="mt-1 font-mono text-base font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    <AnimatedNumber value={pkg.ml.subScores.supervisedEnsemble * 100} decimals={1} suffix="%" />
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">Novelty Anomaly</div>
                  <div className="mt-1 font-mono text-base font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    <AnimatedNumber value={pkg.ml.subScores.noveltyAnomaly * 100} decimals={1} suffix="%" />
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">Rule Engine</div>
                  <div className="mt-1 font-mono text-base font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    <AnimatedNumber value={pkg.ml.subScores.ruleEngine * 100} decimals={1} suffix="%" />
                  </div>
                </div>
              </div>

              {/* SHAP-style Feature Attributions with compositor-only AnimatedScaleBar */}
              <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-2.5">
                <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-medium text-slate-700 dark:text-slate-300">
                    Top Contributing Features (Log-Odds Attribution)
                  </span>
                  <span className="font-mono">{pkg.ml.modelVersion}</span>
                </div>
                {pkg.ml.attributions.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    No elevated risk features observed.
                  </p>
                ) : (
                  pkg.ml.attributions.map((attr, idx) => {
                    const widthPct = Math.min(100, Math.abs(attr.contribution) * 30);
                    const isPositive = attr.contribution >= 0;
                    return (
                      <div key={attr.feature} className="space-y-1">
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="text-slate-800 dark:text-slate-200 truncate">
                            {attr.feature}{' '}
                            <span className="font-mono text-slate-500 dark:text-slate-400">
                              ({attr.value})
                            </span>
                          </span>
                          <span
                            className={`font-mono tabular-nums shrink-0 ${
                              isPositive
                                ? 'text-red-600 dark:text-red-400'
                                : 'text-emerald-600 dark:text-emerald-400'
                            }`}
                          >
                            {isPositive ? '+' : ''}
                            {attr.contribution.toFixed(2)}
                          </span>
                        </div>
                        <AnimatedScaleBar
                          pct={Math.max(6, widthPct)}
                          delay={idx * 0.06}
                          barClassName={
                            isPositive
                              ? 'bg-red-500 dark:bg-red-400'
                              : 'bg-emerald-500 dark:bg-emerald-400'
                          }
                        />
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {/* Right column: Remediation + Attack Path + Obfuscation */}
            <div className="lg:col-span-5 flex flex-col gap-6">
              <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Actionable Remediation
                  </h2>
                  <div className="flex items-center gap-2">
                    {pkg.registry.lastKnownGoodVersion && (
                      <button
                        type="button"
                        onClick={() => handleCopyPinCommand(pkg)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-mono border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                      >
                        {copiedPin ? (
                          <Check className="w-3 h-3 text-emerald-600" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        {copiedPin ? 'Pin cmd copied' : `Pin @${pkg.registry.lastKnownGoodVersion}`}
                      </button>
                    )}
                    {!pkg.allowlisted && (
                      <button
                        type="button"
                        onClick={() => setAllowlistOpen((v) => !v)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                      >
                        <ShieldCheck className="w-3 h-3" />
                        {allowlistOpen ? 'Close Exception' : 'Allowlist PURL'}
                      </button>
                    )}
                  </div>
                </div>

                <AnimatePresence>
                  {allowlistOpen && (
                    <motion.form
                      initial={{ opacity: 0, y: -6 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -4 }}
                      transition={{ duration: 0.18, ease: EASE_OUT_EXPO }}
                      onSubmit={handleCreateAllowlist}
                      className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 space-y-2.5"
                    >
                      <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 break-all">
                        Exception target: {pkg.purl}
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        <input
                          type="text"
                          required
                          value={allowOwner}
                          onChange={(e) => setAllowOwner(e.target.value)}
                          placeholder="owner@org.invalid"
                          aria-label="Allowlist owner"
                          className="px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                        />
                        <input
                          type="date"
                          required
                          value={allowExpiry}
                          onChange={(e) => setAllowExpiry(e.target.value)}
                          aria-label="Allowlist expiry date"
                          className="px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                        />
                      </div>
                      <input
                        type="text"
                        required
                        value={allowReason}
                        onChange={(e) => setAllowReason(e.target.value)}
                        placeholder="Security review ticket / justification..."
                        aria-label="Allowlist justification"
                        className="w-full px-2.5 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                      />
                      {allowError && <p className="text-[11px] text-red-600 dark:text-red-400">{allowError}</p>}
                      <div className="flex justify-end">
                        <button
                          type="submit"
                          disabled={allowBusy}
                          className="px-3 py-1.5 rounded-md text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 hover:opacity-90 disabled:opacity-50"
                        >
                          {allowBusy ? 'Applying & Re-evaluating...' : 'Approve Exception & Re-evaluate'}
                        </button>
                      </div>
                    </motion.form>
                  )}
                </AnimatePresence>

                <ul className="space-y-2 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                  {scan.remediationSummary.map((item, idx) => (
                    <li key={idx} className="flex gap-2">
                      <span className="font-mono text-slate-400 tabular-nums">{idx + 1}.</span>
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
                {scan.blastRadius.highestImpactPath && (
                  <div className="pt-3 border-t border-slate-100 dark:border-slate-800">
                    <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
                      Highest-Impact Attack Path
                    </div>
                    <p className="mt-1 font-mono text-xs text-slate-800 dark:text-slate-200 break-words leading-relaxed">
                      {scan.blastRadius.highestImpactPath.narrative}
                    </p>
                  </div>
                )}
              </div>

              <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Obfuscation & AST Accounting
                  </h2>
                  <span className="font-mono text-xs tabular-nums text-slate-600 dark:text-slate-300">
                    Score {(pkg.obfuscation.score * 100).toFixed(0)}%
                  </span>
                </div>
                <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
                  <div className="flex justify-between">
                    <dt className="text-slate-500 dark:text-slate-400">String entropy</dt>
                    <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {pkg.obfuscation.stringEntropy}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-500 dark:text-slate-400">Hex/Unicode esc</dt>
                    <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {(pkg.obfuscation.hexUnicodeEscapeRatio * 100).toFixed(1)}%
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-500 dark:text-slate-400">Array rotation</dt>
                    <dd className="font-mono text-slate-900 dark:text-slate-100">
                      {pkg.obfuscation.stringArrayRotation ? 'Detected' : 'No'}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-500 dark:text-slate-400">Eval over decode</dt>
                    <dd className="font-mono text-slate-900 dark:text-slate-100">
                      {pkg.obfuscation.evalOverDecoded ? 'Detected' : 'No'}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-500 dark:text-slate-400">Max AST depth</dt>
                    <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {pkg.obfuscation.abnormalAstDepth}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-500 dark:text-slate-400">AST coverage</dt>
                    <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      <button
                        type="button"
                        onClick={() => setShowAstFiles((v) => !v)}
                        className="underline hover:text-slate-600 dark:hover:text-slate-300"
                      >
                        {pkg.astCoverage.parsedFiles}/{pkg.astCoverage.supportedSourceFiles} ({pkg.astCoverage.skippedFiles} skip)
                      </button>
                    </dd>
                  </div>
                </dl>
                <AnimatePresence>
                  {showAstFiles && pkg.astCoverage.files.length > 0 && (
                    <motion.div
                      initial={{ opacity: 0, y: -4 }}
                      animate={{ opacity: 1, y: 0 }}
                      exit={{ opacity: 0, y: -4 }}
                      transition={{ duration: 0.16 }}
                      className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-1.5 text-[11px] font-mono"
                    >
                      {pkg.astCoverage.files.map((f) => (
                        <div key={f.path} className="flex items-center justify-between gap-2 text-slate-600 dark:text-slate-400">
                          <span className="truncate">{f.path}</span>
                          <span
                            className={
                              f.status === 'parsed'
                                ? 'text-emerald-600 dark:text-emerald-400 shrink-0'
                                : 'text-amber-600 dark:text-amber-400 shrink-0'
                            }
                          >
                            {f.status} ({f.lines}L)
                          </span>
                        </div>
                      ))}
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>
            </div>
          </div>

          {/* Static Findings & File:Line Evidence Snippets */}
          <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-3">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Static Rules & Code Evidence ({pkg.ruleHits.length})
                </h2>
                {pkg.ruleHits.length > 0 && (
                  <div className="inline-flex items-center p-0.5 rounded-md bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-800 text-[11px]">
                    {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'] as const).map((sev) => {
                      const active = ruleSeverityFilter === sev;
                      return (
                        <button
                          key={sev}
                          type="button"
                          onClick={() => setRuleSeverityFilter(sev)}
                          className={`relative px-2 py-0.5 rounded font-mono transition-colors ${
                            active
                              ? 'text-slate-900 dark:text-slate-100 font-semibold'
                              : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                          }`}
                        >
                          {active && (
                            <motion.span
                              layoutId="inspector-severity-filter"
                              transition={SPRING_SNAPPY}
                              className="absolute inset-0 rounded bg-white dark:bg-slate-900 shadow-xs"
                              aria-hidden="true"
                            />
                          )}
                          <span className="relative z-10">{sev}</span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                Ruleset {pkg.ml.rulesetVersion} · Static analysis only
              </span>
            </div>

            {pkg.ruleHits.length === 0 ? (
              <div className="p-6 text-sm text-slate-500 dark:text-slate-400">
                No declarative rule violations or suspicious capability tags detected in this package.
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {pkg.ruleHits
                  .filter((h) => ruleSeverityFilter === 'ALL' || h.severity === ruleSeverityFilter)
                  .map((hit, idx) => {
                    const ruleKey = `${hit.ruleId}-${idx}`;
                    return (
                      <motion.div
                        key={ruleKey}
                        initial={{ opacity: 0, y: 6 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ duration: 0.22, delay: Math.min(idx * 0.04, 0.2), ease: EASE_OUT_EXPO }}
                        className="p-6 space-y-3"
                      >
                        <div className="flex flex-wrap items-baseline justify-between gap-2">
                          <div className="space-y-0.5">
                            <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                              <span className={`font-semibold ${bandColor(hit.severity)}`}>{hit.severity}</span>
                              {' · '}
                              {hit.ruleId}
                              {' · ATT&CK '}
                              {hit.attackTechnique}
                              {' · '}
                              {hit.evidence.file}:{hit.evidence.line}
                            </div>
                            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                              {hit.title}
                            </h3>
                          </div>
                          <button
                            type="button"
                            onClick={async () => {
                              await navigator.clipboard.writeText(
                                `${hit.ruleId} (${hit.evidence.file}:${hit.evidence.line}): ${hit.evidence.snippet}`
                              );
                              setCopiedRuleKey(ruleKey);
                              window.setTimeout(() => setCopiedRuleKey(null), 1600);
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] font-mono border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                          >
                            {copiedRuleKey === ruleKey ? (
                              <Check className="w-3 h-3 text-emerald-600" />
                            ) : (
                              <Copy className="w-3 h-3" />
                            )}
                            {copiedRuleKey === ruleKey ? 'Copied' : 'Copy Evidence'}
                          </button>
                        </div>

                        <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                          {hit.description}
                        </p>

                        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 overflow-x-auto">
                          <div className="py-2 font-mono text-xs leading-6">
                            {hit.evidence.contextLines.map((line) => (
                              <div
                                key={line.lineNumber}
                                className={`px-4 flex gap-4 ${
                                  line.highlight
                                    ? 'bg-red-500/10 dark:bg-red-500/15 text-slate-950 dark:text-slate-50'
                                    : 'text-slate-600 dark:text-slate-400'
                                }`}
                              >
                                <span className="w-8 text-right select-none text-slate-400 dark:text-slate-600 tabular-nums shrink-0">
                                  {line.lineNumber}
                                </span>
                                <span className="whitespace-pre">{line.content}</span>
                              </div>
                            ))}
                          </div>
                        </div>

                        <p className="text-xs text-slate-600 dark:text-slate-300">
                          <span className="font-medium text-slate-900 dark:text-slate-100">Remediation: </span>
                          {hit.remediation}
                        </p>
                      </motion.div>
                    );
                  })}
              </div>
            )}
          </div>

          {/* Version-Diff Capability Delta Panel */}
          {pkg.versionDelta && (
            <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Version-Diff Behavioral Delta
                </h2>
                <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                  {pkg.versionDelta.previousVersion} → {pkg.versionDelta.currentVersion}
                </span>
              </div>

              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
                <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950">
                  <div className="text-slate-500 dark:text-slate-400">New Capabilities</div>
                  <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                    {pkg.versionDelta.newCapabilities.length > 0
                      ? `+${pkg.versionDelta.newCapabilities.length} (${pkg.versionDelta.newCapabilities.slice(0, 2).join(', ')})`
                      : 'None'}
                  </div>
                </div>
                <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950">
                  <div className="text-slate-500 dark:text-slate-400">Maintainer Transfer</div>
                  <div
                    className={`mt-1 font-mono font-semibold ${
                      pkg.versionDelta.maintainerChanged
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-emerald-600 dark:text-emerald-400'
                    }`}
                  >
                    {pkg.versionDelta.maintainerChanged
                      ? `${pkg.versionDelta.previousMaintainer ?? 'prev'} → ${pkg.versionDelta.currentMaintainer ?? 'new'}`
                      : 'Unchanged'}
                  </div>
                </div>
                <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950">
                  <div className="text-slate-500 dark:text-slate-400">Provenance Status</div>
                  <div
                    className={`mt-1 font-mono font-semibold ${
                      pkg.versionDelta.provenanceRegressed
                        ? 'text-amber-600 dark:text-amber-400'
                        : 'text-emerald-600 dark:text-emerald-400'
                    }`}
                  >
                    {pkg.versionDelta.provenanceRegressed ? 'Regressed (Lost)' : 'Intact'}
                  </div>
                </div>
                <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950">
                  <div className="text-slate-500 dark:text-slate-400">Integrity / Entropy</div>
                  <div
                    className={`mt-1 font-mono font-semibold tabular-nums ${
                      pkg.versionDelta.integrityMismatchUnchangedVersion
                        ? 'text-red-600 dark:text-red-400'
                        : 'text-slate-900 dark:text-slate-100'
                    }`}
                  >
                    {pkg.versionDelta.integrityMismatchUnchangedVersion
                      ? 'SHA MISMATCH'
                      : `ΔH +${pkg.versionDelta.entropyDelta.toFixed(2)}`}
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Package Version Timeline & Capability Deltas */}
          {pkg.versionTimeline.length > 0 && (
            <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Version Timeline & Capability Deltas
                </h2>
                {pkg.versionDelta && (
                  <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                    Delta {pkg.versionDelta.previousVersion} → {pkg.versionDelta.currentVersion}
                    {pkg.versionDelta.entropyDelta > 0 ? ` · +${pkg.versionDelta.entropyDelta} entropy` : ''}
                  </span>
                )}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                      <th className="py-2.5 px-6 font-medium">Version</th>
                      <th className="py-2.5 px-4 font-medium">Published</th>
                      <th className="py-2.5 px-4 font-medium">Maintainer</th>
                      <th className="py-2.5 px-4 font-medium">Provenance</th>
                      <th className="py-2.5 px-4 font-medium">Capabilities</th>
                      <th className="py-2.5 px-6 font-medium text-right">P(malicious)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono">
                    {pkg.versionTimeline.map((row) => (
                      <tr key={row.version}>
                        <td className="py-3 px-6 font-semibold text-slate-900 dark:text-slate-100">
                          {row.version}
                        </td>
                        <td className="py-3 px-4 text-slate-600 dark:text-slate-400 tabular-nums">
                          {row.publishedAt}
                        </td>
                        <td className="py-3 px-4 text-slate-700 dark:text-slate-300">
                          {row.maintainer}
                        </td>
                        <td className="py-3 px-4">
                          <span
                            className={
                              row.provenanceVerified
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : 'text-amber-600 dark:text-amber-400'
                            }
                          >
                            {row.provenanceVerified ? 'Verified' : 'Unverified'}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-slate-600 dark:text-slate-400">
                          {row.capabilities.length > 0 ? row.capabilities.join(', ') : 'None'}
                        </td>
                        <td className="py-3 px-6 text-right tabular-nums">
                          <span
                            className={
                              row.pMalicious >= 0.72
                                ? 'text-red-600 dark:text-red-400 font-semibold'
                                : 'text-slate-700 dark:text-slate-300'
                            }
                          >
                            {(row.pMalicious * 100).toFixed(1)}%
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </motion.div>
      )}
      </AnimatePresence>
    </div>
  );
}
