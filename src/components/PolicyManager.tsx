import { useEffect, useMemo, useState } from 'react';
import { Download, Play, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { shadowtraceApi } from '../api/client';
import { evaluatePolicyDecision, isAllowlistExpired } from '../engine/reports';
import type { PolicyConfig, RuleCatalogEntry, RuleTestResult, ScanRecord } from '../types/shadowtrace';
import { AnimatedNumber, AnimatedThresholdSpectrum, EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';

interface PolicyManagerProps {
  policy: PolicyConfig;
  policyHash: string;
  scans: ScanRecord[];
  onPolicyUpdated: (policy: PolicyConfig, hash: string) => void;
  onAllScansUpdated: (scans: ScanRecord[]) => void;
}

const POLICY_PRESETS = [
  {
    id: 'strict',
    label: 'Strict Zero-Trust',
    thresholds: { tauWarn: 0.25, tauBlock: 0.55, compositeWarn: 0.2, compositeBlock: 0.4 },
  },
  {
    id: 'balanced',
    label: 'Balanced CI Default',
    thresholds: { tauWarn: 0.35, tauBlock: 0.72, compositeWarn: 0.25, compositeBlock: 0.55 },
  },
  {
    id: 'advisory',
    label: 'Audit / Advisory',
    thresholds: { tauWarn: 0.5, tauBlock: 0.9, compositeWarn: 0.45, compositeBlock: 0.8 },
  },
] as const;

export function PolicyManager({
  policy,
  policyHash,
  scans,
  onPolicyUpdated,
  onAllScansUpdated,
}: PolicyManagerProps) {
  const [subTab, setSubTab] = useState<'policy' | 'rules'>('policy');
  const [draft, setDraft] = useState<PolicyConfig>(policy);
  const [namespacesText, setNamespacesText] = useState(policy.internalNamespaces.join(', '));
  const [saving, setSaving] = useState(false);
  const [batchReevaluating, setBatchReevaluating] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const [newPattern, setNewPattern] = useState('');
  const [newOwner, setNewOwner] = useState('');
  const [newJustification, setNewJustification] = useState('');
  const [newExpiry, setNewExpiry] = useState('2027-06-30');
  const [allowlistError, setAllowlistError] = useState<string | null>(null);

  const [rules, setRules] = useState<RuleCatalogEntry[]>([]);
  const [rulesetVersion, setRulesetVersion] = useState('');
  const [ruleTestResults, setRuleTestResults] = useState<Map<string, RuleTestResult>>(new Map());
  const [ruleSummary, setRuleSummary] = useState<{ passed: number; total: number; ranAt: string } | null>(null);
  const [testingRules, setTestingRules] = useState(false);

  useEffect(() => {
    setDraft(policy);
    setNamespacesText(policy.internalNamespaces.join(', '));
  }, [policy]);

  useEffect(() => {
    shadowtraceApi
      .listRules()
      .then((res) => {
        setRules(res.rules);
        setRulesetVersion(res.rulesetVersion);
      })
      .catch(() => {
        // handled silently
      });
  }, []);

  // Live What-If simulation across all recorded scans as the user drags threshold sliders
  const liveImpactPreview = useMemo(() => {
    let allowCount = 0;
    let warnCount = 0;
    let blockCount = 0;
    let flips = 0;

    for (const sc of scans) {
      const cloned = sc.packages.map((p) => ({ ...p }));
      const simulated = evaluatePolicyDecision(cloned, sc.blastRadius.compositeRisk, draft);
      if (simulated.decision === 'BLOCK') blockCount++;
      else if (simulated.decision === 'WARN') warnCount++;
      else allowCount++;
      if (simulated.decision !== sc.decision) flips++;
    }

    return { allowCount, warnCount, blockCount, flips };
  }, [scans, draft]);

  const handleRunRuleTests = async () => {
    setTestingRules(true);
    try {
      const res = await shadowtraceApi.runRuleTests();
      const map = new Map<string, RuleTestResult>();
      res.results.forEach((r) => map.set(r.ruleId, r));
      setRuleTestResults(map);
      setRuleSummary({ passed: res.passed, total: res.total, ranAt: res.ranAt });
    } finally {
      setTestingRules(false);
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSavedMsg(null);
    try {
      const updatedPayload: PolicyConfig = {
        ...draft,
        internalNamespaces: namespacesText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      };
      const res = await shadowtraceApi.updatePolicy(updatedPayload);
      setDraft(res.policy);
      onPolicyUpdated(res.policy, res.policyHash);
      setSavedMsg('Policy updated and logged to SHA-256 audit chain.');
    } catch (err) {
      setSavedMsg(err instanceof Error ? err.message : 'Failed to save policy');
    } finally {
      setSaving(false);
    }
  };

  const handleBatchReevaluate = async () => {
    setBatchReevaluating(true);
    setSavedMsg(null);
    try {
      const res = await shadowtraceApi.reevaluateAllScans();
      onAllScansUpdated(res.scans);
      setSavedMsg(
        `Re-evaluated ${res.scans.length} scans under active policy (${res.changedCount} gate decision${res.changedCount === 1 ? '' : 's'} updated).`
      );
    } catch (err) {
      setSavedMsg(err instanceof Error ? err.message : 'Batch re-evaluation failed');
    } finally {
      setBatchReevaluating(false);
    }
  };

  const handleDownloadPolicyYaml = async () => {
    try {
      const yaml = await shadowtraceApi.getPolicyYaml();
      const blob = new Blob([yaml], { type: 'text/yaml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'shadowtrace.yml';
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      // handled silently
    }
  };

  const handleAddAllowlist = async (e: React.FormEvent) => {
    e.preventDefault();
    setAllowlistError(null);
    try {
      const res = await shadowtraceApi.addAllowlist({
        purlPattern: newPattern,
        owner: newOwner,
        justification: newJustification,
        expiresAt: newExpiry,
      });
      setDraft(res.policy);
      onPolicyUpdated(res.policy, res.policyHash);
      setNewPattern('');
      setNewOwner('');
      setNewJustification('');
    } catch (err) {
      setAllowlistError(err instanceof Error ? err.message : 'Could not add entry');
    }
  };

  const handleDeleteAllowlist = async (id: string) => {
    try {
      const res = await shadowtraceApi.deleteAllowlist(id);
      setDraft(res.policy);
      onPolicyUpdated(res.policy, res.policyHash);
    } catch {
      // handled silently
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Policy, Allowlist & Rule Catalog
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Drag risk thresholds to preview live gate impact across recorded scans before saving or batch re-evaluating.
          </p>
        </div>

        <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-800 shrink-0">
          {([
            ['policy', 'Policy & Allowlist'],
            ['rules', `Rule Catalog (${rules.length})`],
          ] as const).map(([key, label]) => {
            const active = subTab === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => setSubTab(key)}
                className={`relative px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'text-slate-900 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {active && (
                  <motion.span
                    layoutId="policy-rules-tab"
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

      <AnimatePresence mode="wait">
      {subTab === 'policy' ? (
        <motion.div
          key="policy-view"
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -4 }}
          transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
          className="space-y-6"
        >
          <div className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            policy_sha256: {policyHash.slice(0, 18)} · Exit codes: 0 allow · 10 warn · 20 block · 30 error
          </div>

          <form
            onSubmit={handleSavePolicy}
            className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-6"
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 dark:border-slate-800 pb-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Interactive Gate Thresholds (shadowtrace.yml)
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Pick a security posture preset or tune sliders to watch real scans sweep across gate zones.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {POLICY_PRESETS.map((preset) => (
                  <motion.button
                    key={preset.id}
                    type="button"
                    whileHover={{ y: -1 }}
                    whileTap={{ scale: 0.96 }}
                    transition={SPRING_SNAPPY}
                    onClick={() =>
                      setDraft((d) => ({
                        ...d,
                        thresholds: { ...preset.thresholds },
                      }))
                    }
                    className="px-2.5 py-1 rounded-md text-[11px] font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                  >
                    {preset.label}
                  </motion.button>
                ))}
              </div>
            </div>

            {/* Live Animated Threshold Spectrum + Simulated Gate Distribution */}
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/70 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="font-medium text-slate-700 dark:text-slate-300">
                  Live Preview Across {scans.length} Recorded Scans:
                </div>
                <div className="flex flex-wrap items-center gap-5 font-mono tabular-nums">
                  <span className="text-red-600 dark:text-red-400 font-semibold">
                    BLOCK: <AnimatedNumber value={liveImpactPreview.blockCount} />
                  </span>
                  <span className="text-amber-600 dark:text-amber-400 font-semibold">
                    WARN: <AnimatedNumber value={liveImpactPreview.warnCount} />
                  </span>
                  <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
                    ALLOW: <AnimatedNumber value={liveImpactPreview.allowCount} />
                  </span>
                  {liveImpactPreview.flips > 0 && (
                    <motion.span
                      key={liveImpactPreview.flips}
                      initial={{ scale: 0.9, opacity: 0.6 }}
                      animate={{ scale: 1, opacity: 1 }}
                      transition={SPRING_SNAPPY}
                      className="text-slate-900 dark:text-slate-100 font-semibold"
                    >
                      {liveImpactPreview.flips} gate change{liveImpactPreview.flips === 1 ? '' : 's'} pending
                    </motion.span>
                  )}
                </div>
              </div>
              <AnimatedThresholdSpectrum
                tauWarn={draft.thresholds.tauWarn}
                tauBlock={draft.thresholds.tauBlock}
                markers={scans.map((s) => ({
                  id: s.id,
                  label: s.projectName,
                  score: s.maxPMalicious,
                }))}
              />
            </div>

            {/* Interactive Range Sliders */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
              <label className="block space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-300">Warn (tau_warn)</span>
                  <span className="font-mono tabular-nums font-semibold text-amber-600 dark:text-amber-400">
                    {(draft.thresholds.tauWarn * 100).toFixed(0)}%
                  </span>
                </div>
                <input
                  type="range"
                  step="0.01"
                  min="0.05"
                  max="0.90"
                  value={draft.thresholds.tauWarn}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    setDraft((d) => ({
                      ...d,
                      thresholds: {
                        ...d.thresholds,
                        tauWarn: v,
                        tauBlock: Math.max(d.thresholds.tauBlock, Number(Math.min(0.99, v + 0.05).toFixed(2))),
                      },
                    }));
                  }}
                  className="w-full accent-slate-900 dark:accent-slate-100"
                />
              </label>

              <label className="block space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-300">Block (tau_block)</span>
                  <span className="font-mono tabular-nums font-semibold text-red-600 dark:text-red-400">
                    {(draft.thresholds.tauBlock * 100).toFixed(0)}%
                  </span>
                </div>
                <input
                  type="range"
                  step="0.01"
                  min="0.10"
                  max="0.99"
                  value={draft.thresholds.tauBlock}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    setDraft((d) => ({
                      ...d,
                      thresholds: {
                        ...d.thresholds,
                        tauBlock: v,
                        tauWarn: Math.min(d.thresholds.tauWarn, Number(Math.max(0.05, v - 0.05).toFixed(2))),
                      },
                    }));
                  }}
                  className="w-full accent-slate-900 dark:accent-slate-100"
                />
              </label>

              <label className="block space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-300">Composite Warn</span>
                  <span className="font-mono tabular-nums font-semibold text-amber-600 dark:text-amber-400">
                    {(draft.thresholds.compositeWarn * 100).toFixed(0)}%
                  </span>
                </div>
                <input
                  type="range"
                  step="0.01"
                  min="0.05"
                  max="0.90"
                  value={draft.thresholds.compositeWarn}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    setDraft((d) => ({
                      ...d,
                      thresholds: {
                        ...d.thresholds,
                        compositeWarn: v,
                        compositeBlock: Math.max(
                          d.thresholds.compositeBlock,
                          Number(Math.min(0.99, v + 0.05).toFixed(2))
                        ),
                      },
                    }));
                  }}
                  className="w-full accent-slate-900 dark:accent-slate-100"
                />
              </label>

              <label className="block space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-300">Composite Block</span>
                  <span className="font-mono tabular-nums font-semibold text-red-600 dark:text-red-400">
                    {(draft.thresholds.compositeBlock * 100).toFixed(0)}%
                  </span>
                </div>
                <input
                  type="range"
                  step="0.01"
                  min="0.10"
                  max="0.99"
                  value={draft.thresholds.compositeBlock}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    setDraft((d) => ({
                      ...d,
                      thresholds: {
                        ...d.thresholds,
                        compositeBlock: v,
                        compositeWarn: Math.min(
                          d.thresholds.compositeWarn,
                          Number(Math.max(0.05, v - 0.05).toFixed(2))
                        ),
                      },
                    }));
                  }}
                  className="w-full accent-slate-900 dark:accent-slate-100"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Internal Namespaces (Dependency Confusion Guard)
                </span>
                <input
                  type="text"
                  value={namespacesText}
                  onChange={(e) => setNamespacesText(e.target.value)}
                  placeholder="@zeal-internal/, corp-billing-"
                  className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  On Analyzer Error / Timeout
                </span>
                <select
                  value={draft.onAnalyzerError}
                  onChange={(e) =>
                    setDraft((d) => ({
                      ...d,
                      onAnalyzerError: e.target.value as PolicyConfig['onAnalyzerError'],
                    }))
                  }
                  className="w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                >
                  <option value="fail-closed-on-evidence">
                    Fail closed on BLOCK evidence; warn + audit on infra errors (Default)
                  </option>
                  <option value="fail-closed">Always fail closed (Exit 30)</option>
                  <option value="fail-open-warn">Fail open with loud warning & audit record</option>
                </select>
              </label>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <div className="text-xs text-emerald-600 dark:text-emerald-400">
                {savedMsg ?? ''}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleDownloadPolicyYaml}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  Export shadowtrace.yml
                </button>
                <button
                  type="button"
                  disabled={batchReevaluating}
                  onClick={handleBatchReevaluate}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${batchReevaluating ? 'animate-spin' : ''}`} />
                  {batchReevaluating ? 'Re-evaluating...' : 'Re-evaluate All Scans'}
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="px-4 py-2 rounded-lg text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 hover:opacity-90 disabled:opacity-50 transition-opacity whitespace-nowrap"
                >
                  {saving ? 'Saving...' : 'Save Policy'}
                </button>
              </div>
            </div>
          </form>

          {/* Allowlist Manager */}
          <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Time-Bounded Allowlist Exceptions
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Every exception requires an owner, justification, and expiry date. Expired entries automatically fail the CI gate.
              </p>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                    <th className="py-2.5 px-6 font-medium">PURL Pattern</th>
                    <th className="py-2.5 px-4 font-medium">Owner</th>
                    <th className="py-2.5 px-4 font-medium">Justification</th>
                    <th className="py-2.5 px-4 font-medium">Expires</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-6 font-medium text-right">Revoke</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {policy.allowlist.map((entry) => {
                    const expired = isAllowlistExpired(entry);
                    return (
                      <tr key={entry.id}>
                        <td className="py-3 px-6 font-mono text-slate-900 dark:text-slate-100">
                          {entry.purlPattern}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400">
                          {entry.owner}
                        </td>
                        <td className="py-3 px-4 text-slate-700 dark:text-slate-300 max-w-sm">
                          {entry.justification}
                        </td>
                        <td className="py-3 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {entry.expiresAt}
                        </td>
                        <td className="py-3 px-4 font-mono whitespace-nowrap">
                          <span
                            className={
                              expired
                                ? 'text-red-600 dark:text-red-400 font-semibold'
                                : 'text-emerald-600 dark:text-emerald-400 font-semibold'
                            }
                          >
                            {expired ? 'Expired (Fails Gate)' : 'Active'}
                          </span>
                        </td>
                        <td className="py-3 px-6 text-right">
                          <button
                            type="button"
                            onClick={() => handleDeleteAllowlist(entry.id)}
                            aria-label={`Revoke allowlist ${entry.purlPattern}`}
                            className="p-1.5 rounded text-slate-400 hover:text-red-600 dark:hover:text-red-400 transition-colors"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <form
              onSubmit={handleAddAllowlist}
              className="p-6 border-t border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/50 space-y-4"
            >
              <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                Add Allowlist Entry
              </div>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                <input
                  type="text"
                  required
                  value={newPattern}
                  onChange={(e) => setNewPattern(e.target.value)}
                  placeholder="pkg:npm/example@1.2.*"
                  aria-label="PURL pattern"
                  className="px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
                <input
                  type="text"
                  required
                  value={newOwner}
                  onChange={(e) => setNewOwner(e.target.value)}
                  placeholder="owner@org.invalid"
                  aria-label="Owner"
                  className="px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
                <input
                  type="text"
                  required
                  value={newJustification}
                  onChange={(e) => setNewJustification(e.target.value)}
                  placeholder="Justification for temporary override"
                  aria-label="Justification"
                  className="px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                />
                <div className="flex items-center gap-2">
                  <input
                    type="date"
                    required
                    value={newExpiry}
                    onChange={(e) => setNewExpiry(e.target.value)}
                    aria-label="Expiry date"
                    className="flex-1 px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
                  />
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1 px-3.5 py-2 rounded-lg text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 hover:opacity-90 whitespace-nowrap shrink-0"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    Add
                  </button>
                </div>
              </div>
              {allowlistError && (
                <p className="text-xs text-red-600 dark:text-red-400">{allowlistError}</p>
              )}
            </form>
          </div>
        </motion.div>
      ) : (
        /* Declarative Rule Catalog & Live Positive/Negative Fixture Self-Tests */
        <motion.div
          key="rules-view"
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -4 }}
          transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
          className="space-y-4"
        >
          <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Declarative Detection Ruleset · {rulesetVersion}
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {ruleSummary
                  ? `Fixture self-test completed: ${ruleSummary.passed}/${ruleSummary.total} rules passed both positive & negative assertions.`
                  : 'Every declarative rule ships with inert positive and negative fixture assertions mapped to MITRE ATT&CK.'}
              </p>
            </div>
            <button
              type="button"
              disabled={testingRules}
              onClick={handleRunRuleTests}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Play className="w-3.5 h-3.5" />
              {testingRules ? 'Testing Fixtures...' : 'Run Rule Self-Tests'}
            </button>
          </div>

          <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                    <th className="py-3 px-5 font-medium">Rule ID & Severity</th>
                    <th className="py-3 px-4 font-medium">Ecosystem · ATT&CK</th>
                    <th className="py-3 px-4 font-medium">Description & Remediation</th>
                    <th className="py-3 px-5 font-medium text-right">Fixture Test</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {rules.map((rule) => {
                    const testRes = ruleTestResults.get(rule.ruleId);
                    return (
                      <tr key={rule.ruleId}>
                        <td className="py-3.5 px-5 align-top whitespace-nowrap font-mono">
                          <div className="font-semibold text-slate-900 dark:text-slate-100">
                            {rule.ruleId}
                          </div>
                          <div
                            className={`mt-0.5 text-[11px] font-semibold ${
                              rule.severity === 'CRITICAL'
                                ? 'text-red-600 dark:text-red-400'
                                : rule.severity === 'HIGH' || rule.severity === 'MEDIUM'
                                  ? 'text-amber-600 dark:text-amber-400'
                                  : 'text-emerald-600 dark:text-emerald-400'
                            }`}
                          >
                            {rule.severity}
                          </div>
                        </td>
                        <td className="py-3.5 px-4 align-top font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {rule.ecosystem} · {rule.attackTechnique}
                        </td>
                        <td className="py-3.5 px-4 align-top max-w-lg">
                          <div className="font-medium text-slate-900 dark:text-slate-100">
                            {rule.title}
                          </div>
                          <p className="mt-0.5 text-slate-500 dark:text-slate-400 leading-relaxed">
                            {rule.description}
                          </p>
                        </td>
                        <td className="py-3.5 px-5 align-top text-right font-mono whitespace-nowrap">
                          {testRes ? (
                            <motion.span
                              initial={{ opacity: 0, scale: 0.85 }}
                              animate={{ opacity: 1, scale: 1 }}
                              transition={SPRING_SNAPPY}
                              className={
                                testRes.status === 'PASS'
                                  ? 'inline-block text-emerald-600 dark:text-emerald-400 font-semibold'
                                  : 'inline-block text-red-600 dark:text-red-400 font-semibold'
                              }
                            >
                              {testRes.status} (+/− · {testRes.durationMs}ms)
                            </motion.span>
                          ) : (
                            <span className="text-slate-400">Not run</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </motion.div>
      )}
      </AnimatePresence>
    </div>
  );
}
