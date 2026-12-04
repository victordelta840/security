import { useEffect, useState } from 'react';
import { Download, Play } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { shadowtraceApi } from '../api/client';
import type { ClaimMatrixRow, EvalSuiteResult } from '../types/shadowtrace';
import { AnimatedNumber, AnimatedScaleBar, EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';

interface EvaluationLabProps {
  onClaimsUpdated: (claims: ClaimMatrixRow[]) => void;
}

export function EvaluationLab({ onClaimsUpdated }: EvaluationLabProps) {
  const [evalResult, setEvalResult] = useState<EvalSuiteResult | null>(null);
  const [cacheEntries, setCacheEntries] = useState<number>(0);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    shadowtraceApi
      .getLatestEval()
      .then((res) => {
        if (!active) return;
        setEvalResult(res.result);
        setCacheEntries(res.cacheEntries);
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Failed to load evaluation metrics');
      });
    return () => {
      active = false;
    };
  }, []);

  const handleRunSuite = async () => {
    setRunning(true);
    setError(null);
    try {
      const res = await shadowtraceApi.runEvalSuite();
      setEvalResult(res.result);
      setCacheEntries(res.cacheEntries);
      onClaimsUpdated(res.claims);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Benchmark run failed');
    } finally {
      setRunning(false);
    }
  };

  const downloadFile = (content: string, filename: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Evaluation, Ablation & Benchmark Lab
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Reproducible evaluation against the inert multi-ecosystem benchmark corpus, 4-way model ablations, evasion robustness tests, and timed latency benchmarks.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {evalResult && (
            <>
              <button
                type="button"
                onClick={() =>
                  downloadFile(
                    evalResult.resultsMarkdown,
                    `shadowtrace-${evalResult.runId}-RESULTS.md`,
                    'text/markdown'
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                RESULTS.md
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadFile(
                    JSON.stringify(evalResult, null, 2),
                    `shadowtrace-${evalResult.runId}-metrics.json`,
                    'application/json'
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                metrics.json
              </button>
            </>
          )}
          <motion.button
            type="button"
            whileHover={{ y: -1 }}
            whileTap={{ scale: 0.97 }}
            transition={SPRING_SNAPPY}
            disabled={running}
            onClick={handleRunSuite}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 hover:opacity-90 disabled:opacity-50 whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" />
            {running ? 'Running Suite...' : 'Re-run Benchmark Suite'}
          </motion.button>
        </div>
      </div>

      <AnimatePresence>
        {running && (
          <motion.div
            initial={{ opacity: 0, scaleY: 0 }}
            animate={{ opacity: 1, scaleY: 1 }}
            exit={{ opacity: 0, scaleY: 0 }}
            transition={{ duration: 0.18, ease: EASE_OUT_EXPO }}
            className="h-1 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden"
          >
            <div className="h-full w-1/3 rounded-full bg-slate-900 dark:bg-slate-100 st-scan-sweep" />
          </motion.div>
        )}
      </AnimatePresence>

      {error && (
        <div role="alert" className="text-xs text-red-600 dark:text-red-400">
          {error}
        </div>
      )}

      {!evalResult ? (
        <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-8 text-sm text-slate-500 dark:text-slate-400">
          Running live benchmark measurements...
        </div>
      ) : (
        <>
          {/* Run Provenance Metadata Line */}
          <div className="text-xs font-mono text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-x-3 gap-y-1">
            <span>Run ID: {evalResult.runId}</span>
            <span aria-hidden="true">·</span>
            <span>Corpus: {evalResult.corpusSize} inert fixtures ({evalResult.maliciousCount} malicious, {evalResult.benignCount} benign)</span>
            <span aria-hidden="true">·</span>
            <span>Threshold: tau_warn = {evalResult.thresholdUsed}</span>
            <span aria-hidden="true">·</span>
            <span>Verdict Cache Entries: {cacheEntries}</span>
          </div>

          {/* Primary Measured Metrics Strip */}
          <motion.div
            key={evalResult.runId}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3, ease: EASE_OUT_EXPO }}
            className="grid grid-cols-2 lg:grid-cols-5 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800"
          >
            <div className="p-5">
              <div className="text-xs text-slate-500 dark:text-slate-400">Precision</div>
              <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100">
                <AnimatedNumber value={evalResult.overall.precision * 100} decimals={1} suffix="%" />
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs text-slate-500 dark:text-slate-400">Recall</div>
              <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100">
                <AnimatedNumber value={evalResult.overall.recall * 100} decimals={1} suffix="%" />
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs text-slate-500 dark:text-slate-400">F1 Score</div>
              <div className="mt-1.5 font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400">
                <AnimatedNumber value={evalResult.overall.f1 * 100} decimals={1} suffix="%" />
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs text-slate-500 dark:text-slate-400">False-Positive Rate</div>
              <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100">
                <AnimatedNumber value={evalResult.overall.fpr * 100} decimals={1} suffix="%" />
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs text-slate-500 dark:text-slate-400">Explanation Completeness</div>
              <div className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100">
                <AnimatedNumber value={evalResult.overall.explanationCompleteness * 100} suffix="%" />
              </div>
            </div>
          </motion.div>

          {/* Confusion Matrix + Attack Family Breakdown */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Confusion Matrix (Hybrid Stacker)
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Measured on {evalResult.corpusSize} labeled inert packages · Alerts / 1k: {evalResult.overall.alertsPer1000}
                </p>
              </div>

              <div className="grid grid-cols-2 gap-3 font-mono text-xs">
                {[
                  {
                    label: 'True Positive (TP)',
                    value: evalResult.overall.matrix.tp,
                    color: 'text-emerald-600 dark:text-emerald-400',
                  },
                  {
                    label: 'False Positive (FP)',
                    value: evalResult.overall.matrix.fp,
                    color: 'text-amber-600 dark:text-amber-400',
                  },
                  {
                    label: 'False Negative (FN)',
                    value: evalResult.overall.matrix.fn,
                    color: 'text-red-600 dark:text-red-400',
                  },
                  {
                    label: 'True Negative (TN)',
                    value: evalResult.overall.matrix.tn,
                    color: 'text-slate-900 dark:text-slate-100',
                  },
                ].map((cell, idx) => (
                  <motion.div
                    key={cell.label}
                    initial={{ opacity: 0, y: 6 }}
                    animate={{ opacity: 1, y: 0 }}
                    whileHover={{ y: -1 }}
                    transition={{ duration: 0.24, delay: idx * 0.04, ease: EASE_OUT_EXPO }}
                    className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950"
                  >
                    <div className="text-slate-500 dark:text-slate-400">{cell.label}</div>
                    <div className={`mt-1 text-2xl font-semibold tabular-nums ${cell.color}`}>
                      <AnimatedNumber value={cell.value} />
                    </div>
                  </motion.div>
                ))}
              </div>
            </div>

            <div className="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Detection Recall by Attack Family
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Per-category coverage across typosquatting, install-hook exfiltration, obfuscation, dependency confusion, and workflow poisoning.
                </p>
              </div>
              <div className="space-y-3">
                {evalResult.byAttackFamily.map((fam, idx) => (
                  <div key={fam.family} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="capitalize font-medium text-slate-800 dark:text-slate-200">
                        {fam.family}
                      </span>
                      <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
                        {fam.detected}/{fam.total} ({(fam.recall * 100).toFixed(0)}%)
                      </span>
                    </div>
                    <AnimatedScaleBar
                      pct={Math.max(4, fam.recall * 100)}
                      delay={idx * 0.06}
                      trackClassName="h-2 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden"
                      barClassName="bg-slate-900 dark:bg-slate-100"
                    />
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* 4-Way Ablation Table */}
          <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                4-Way Model Ablation Comparison
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Compares declarative rules, supervised behavioral features, novelty anomaly distance, and the Platt-calibrated hybrid stacker on identical fixtures.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                    <th className="py-3 px-6 font-medium">Configuration</th>
                    <th className="py-3 px-4 font-medium text-right">Precision</th>
                    <th className="py-3 px-4 font-medium text-right">Recall</th>
                    <th className="py-3 px-4 font-medium text-right">F1 Score</th>
                    <th className="py-3 px-4 font-medium text-right">FPR</th>
                    <th className="py-3 px-6 font-medium text-right">TP / FP / FN</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {evalResult.ablations.map((row) => {
                    const isHybrid = row.mode.includes('Hybrid');
                    return (
                      <tr
                        key={row.mode}
                        className={isHybrid ? 'bg-slate-50/80 dark:bg-slate-800/40' : undefined}
                      >
                        <td className="py-3.5 px-6">
                          <div className="font-semibold text-slate-900 dark:text-slate-100">
                            {row.mode}
                          </div>
                          <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                            {row.description}
                          </div>
                        </td>
                        <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-800 dark:text-slate-200">
                          {(row.metrics.precision * 100).toFixed(1)}%
                        </td>
                        <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-800 dark:text-slate-200">
                          {(row.metrics.recall * 100).toFixed(1)}%
                        </td>
                        <td className="py-3.5 px-4 text-right font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                          {(row.metrics.f1 * 100).toFixed(1)}%
                        </td>
                        <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                          {(row.metrics.fpr * 100).toFixed(1)}%
                        </td>
                        <td className="py-3.5 px-6 text-right font-mono tabular-nums text-slate-600 dark:text-slate-400">
                          {row.metrics.matrix.tp} / {row.metrics.matrix.fp} / {row.metrics.matrix.fn}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Robustness & Evasion Stress Tests */}
          <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Adversarial Robustness & Benign Minification Stress Tests
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Behavior-preserving evasion transforms and benign minification probes — reporting honest detection limitations alongside passes.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                    <th className="py-3 px-6 font-medium">Transformation Case</th>
                    <th className="py-3 px-4 font-medium text-right">Original P</th>
                    <th className="py-3 px-4 font-medium text-right">Transformed P</th>
                    <th className="py-3 px-4 font-medium">Outcome</th>
                    <th className="py-3 px-6 font-medium">Engineering Notes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {evalResult.robustness.map((tc) => (
                    <tr key={tc.name}>
                      <td className="py-3.5 px-6 font-medium text-slate-900 dark:text-slate-100">
                        {tc.name}
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {(tc.originalScore * 100).toFixed(1)}%
                      </td>
                      <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {(tc.transformedScore * 100).toFixed(1)}%
                      </td>
                      <td className="py-3.5 px-4 font-mono whitespace-nowrap">
                        <span
                          className={
                            tc.passed
                              ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                              : 'text-amber-600 dark:text-amber-400 font-semibold'
                          }
                        >
                          {tc.passed ? 'HELD' : 'EVADED (Known Limit)'}
                        </span>
                      </td>
                      <td className="py-3.5 px-6 text-slate-600 dark:text-slate-400 max-w-md leading-relaxed">
                        {tc.notes}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Latency & Graph Scale Benchmarks */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Lockfile Diff Latency (Cold vs Warm Verdict Cache)
                </h2>
              </div>
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                    <th className="py-2.5 px-6 font-medium">Changed Deps</th>
                    <th className="py-2.5 px-4 font-medium text-right">Cold p50 / p95</th>
                    <th className="py-2.5 px-4 font-medium text-right">Warm p50 / p95</th>
                    <th className="py-2.5 px-6 font-medium text-right">Speedup</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono tabular-nums">
                  {evalResult.latencyBenchmarks.map((row) => (
                    <tr key={row.changedDeps}>
                      <td className="py-3 px-6 text-slate-900 dark:text-slate-100 font-medium">
                        {row.changedDeps} deps
                      </td>
                      <td className="py-3 px-4 text-right text-slate-700 dark:text-slate-300">
                        {row.coldP50Ms} / {row.coldP95Ms} ms
                      </td>
                      <td className="py-3 px-4 text-right text-emerald-600 dark:text-emerald-400">
                        {row.warmP50Ms} / {row.warmP95Ms} ms
                      </td>
                      <td className="py-3 px-6 text-right font-semibold text-slate-900 dark:text-slate-100">
                        {row.speedupRatio}x
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Synthetic Blast-Radius Graph Traversal Latency
                </h2>
              </div>
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                    <th className="py-2.5 px-6 font-medium">Synthetic Size</th>
                    <th className="py-2.5 px-4 font-medium text-right">Edges</th>
                    <th className="py-2.5 px-4 font-medium text-right">p50 Latency</th>
                    <th className="py-2.5 px-6 font-medium text-right">p95 Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800 font-mono tabular-nums">
                  {evalResult.graphBenchmarks.map((row) => (
                    <tr key={row.nodeCount}>
                      <td className="py-3 px-6 text-slate-900 dark:text-slate-100 font-medium">
                        {row.nodeCount.toLocaleString()} nodes
                      </td>
                      <td className="py-3 px-4 text-right text-slate-600 dark:text-slate-400">
                        {row.edgeCount.toLocaleString()}
                      </td>
                      <td className="py-3 px-4 text-right text-slate-900 dark:text-slate-100">
                        {row.p50Ms} ms
                      </td>
                      <td className="py-3 px-6 text-right text-slate-900 dark:text-slate-100">
                        {row.p95Ms} ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
