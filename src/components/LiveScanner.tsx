import { useMemo, useRef, useState } from 'react';
import { Check, Play, Upload } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { shadowtraceApi } from '../api/client';
import {
  analyzeGitHubWorkflow,
  analyzeSourceCode,
  diffLockfiles,
  parseLockfile,
} from '../engine/analyzer';
import { LIVE_SCAN_PRESETS } from '../engine/seed';
import type { Ecosystem, LiveScanRequest, ScanRecord } from '../types/shadowtrace';
import { AnimatedNumber, AnimatedScaleBar, EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';

const SCAN_STAGES = [
  '01. Lockfile & Integrity Diff',
  '02. Static Capability & Entropy AST',
  '03. Hybrid Platt Calibration',
  '04. Blast-Radius & SHA-256 Sealing',
];

interface LiveScannerProps {
  onScanComplete: (scan: ScanRecord) => void;
}

export function LiveScanner({ onScanComplete }: LiveScannerProps) {
  const [form, setForm] = useState<LiveScanRequest>(LIVE_SCAN_PRESETS[0].payload);
  const [activePresetId, setActivePresetId] = useState<string | null>(LIVE_SCAN_PRESETS[0].id);
  const [submitting, setSubmitting] = useState(false);
  const [scanStage, setScanStage] = useState<number>(-1);
  const [error, setError] = useState<string | null>(null);
  const [uploadedName, setUploadedName] = useState<string | null>(null);
  const [draggingOver, setDraggingOver] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const baseFileInputRef = useRef<HTMLInputElement | null>(null);

  const applyPreset = (presetId: string) => {
    const found = LIVE_SCAN_PRESETS.find((p) => p.id === presetId);
    if (found) {
      setForm(structuredClone(found.payload));
      setActivePresetId(presetId);
      setUploadedName(null);
      setError(null);
    }
  };

  const handleFileUpload = (file: File, target: 'head' | 'base' = 'head') => {
    if (file.size > 400_000) {
      setError('File exceeds 400 KB static-analysis upload limit.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      if (target === 'base') {
        setForm((prev) => ({ ...prev, baseContent: content }));
        setActivePresetId(null);
        setError(null);
        return;
      }
      const lower = file.name.toLowerCase();
      let mode: LiveScanRequest['mode'] = 'source-snippet';
      let ecosystem: Ecosystem = 'npm';

      if (lower.endsWith('.yml') || lower.endsWith('.yaml')) {
        mode = 'workflow-yaml';
        ecosystem = 'github-actions';
      } else if (
        lower.includes('package-lock') ||
        lower.includes('yarn.lock') ||
        lower.includes('pnpm-lock') ||
        lower === 'package.json'
      ) {
        mode = 'lockfile-diff';
        ecosystem = 'npm';
      } else if (lower.includes('requirements') || lower.includes('poetry.lock') || lower.includes('pipfile')) {
        mode = 'lockfile-diff';
        ecosystem = 'pypi';
      } else if (lower.endsWith('.py')) {
        mode = 'source-snippet';
        ecosystem = 'pypi';
      }

      setForm((prev) => ({
        ...prev,
        mode,
        ecosystem,
        packageName: file.name,
        headContent: content,
      }));
      setActivePresetId(null);
      setUploadedName(file.name);
      setError(null);
    };
    reader.readAsText(file);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.headContent.trim()) {
      setError('Paste or upload a lockfile, source snippet, or GitHub Actions workflow to analyze.');
      return;
    }
    setSubmitting(true);
    setScanStage(0);
    setError(null);
    const timers: number[] = [];
    timers.push(window.setTimeout(() => setScanStage(1), 130));
    timers.push(window.setTimeout(() => setScanStage(2), 270));
    timers.push(window.setTimeout(() => setScanStage(3), 410));

    try {
      const [{ scan }] = await Promise.all([
        shadowtraceApi.runScan(form),
        new Promise((resolve) => window.setTimeout(resolve, 560)),
      ]);
      setScanStage(4);
      onScanComplete(scan);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      timers.forEach((id) => window.clearTimeout(id));
      setSubmitting(false);
      setScanStage(-1);
    }
  };

  // Real-time client-side pre-flight static telemetry as the user edits or pastes input
  const livePreflight = useMemo(() => {
    const content = form.headContent.trim();
    if (!content) {
      return {
        itemsLabel: '0 lines',
        entropy: 0,
        ruleCount: 0,
        capabilities: [] as string[],
        integrityMismatches: 0,
      };
    }

    if (form.mode === 'workflow-yaml' || form.ecosystem === 'github-actions') {
      const res = analyzeGitHubWorkflow(content, form.packageName || '.github/workflows/ci.yml');
      return {
        itemsLabel: `${res.coverage.lines} YAML lines`,
        entropy: res.obfuscation.stringEntropy,
        ruleCount: res.ruleHits.length,
        capabilities: Array.from(new Set(res.capabilities.map((c) => c.tag))),
        integrityMismatches: 0,
      };
    }

    if (form.mode === 'lockfile-diff') {
      const baseDeps = form.baseContent ? parseLockfile(form.baseContent, form.ecosystem) : [];
      const headDeps = parseLockfile(content, form.ecosystem);
      const diffs = diffLockfiles(baseDeps, headDeps);
      const changed = diffs.filter((d) => d.changeType !== 'unchanged').length;
      const mismatches = diffs.filter((d) => d.integrityMismatchUnchangedVersion).length;
      const inline = analyzeSourceCode(content, 'lockfile', form.ecosystem);
      return {
        itemsLabel: `${headDeps.length} parsed deps (${changed} changed)`,
        entropy: inline.obfuscation.stringEntropy,
        ruleCount: inline.ruleHits.length + mismatches,
        capabilities: Array.from(new Set(inline.capabilities.map((c) => c.tag))),
        integrityMismatches: mismatches,
      };
    }

    const res = analyzeSourceCode(
      content,
      form.ecosystem === 'pypi' ? 'setup.py' : 'index.js',
      form.ecosystem
    );
    return {
      itemsLabel: `${res.coverage.lines} source lines`,
      entropy: res.obfuscation.stringEntropy,
      ruleCount: res.ruleHits.length,
      capabilities: Array.from(new Set(res.capabilities.map((c) => c.tag))),
      integrityMismatches: 0,
    };
  }, [form.headContent, form.baseContent, form.mode, form.ecosystem, form.packageName]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Live Supply-Chain Scanner
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Upload or paste a lockfile diff, source file, or GitHub Actions workflow to run static analysis, verdict caching, calibrated scoring, blast-radius mapping, and SHA-256 audit sealing.
          </p>
        </div>

        <div className="shrink-0">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.txt,.lock,.yaml,.yml,.js,.ts,.mjs,.cjs,.py"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) handleFileUpload(file);
              e.target.value = '';
            }}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            <Upload className="w-3.5 h-3.5" />
            {uploadedName ? `Loaded: ${uploadedName}` : 'Upload Local File'}
          </button>
        </div>
      </div>

      {/* Inert Demo Presets with gliding layoutId selection frame */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3">
        {LIVE_SCAN_PRESETS.map((preset, idx) => {
          const isSelected = activePresetId === preset.id;
          return (
            <motion.button
              key={preset.id}
              type="button"
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              whileHover={{ y: -2 }}
              whileTap={{ scale: 0.985 }}
              transition={{ duration: 0.22, delay: idx * 0.035, ease: EASE_OUT_EXPO }}
              onClick={() => applyPreset(preset.id)}
              className="relative text-left p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-400 dark:hover:border-slate-600 transition-colors"
            >
              {isSelected && (
                <motion.span
                  layoutId="scanner-preset-ring"
                  transition={SPRING_SNAPPY}
                  className="pointer-events-none absolute -inset-px rounded-xl border-2 border-slate-900 dark:border-slate-100"
                  aria-hidden="true"
                />
              )}
              <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                {preset.payload.ecosystem} · {preset.payload.mode}
              </div>
              <div className="mt-1 text-xs font-semibold text-slate-900 dark:text-slate-100">
                {preset.label}
              </div>
              <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed line-clamp-2">
                {preset.subtitle}
              </p>
            </motion.button>
          );
        })}
      </div>

      {/* Live 4-Stage Pipeline Choreography Stepper with active sweep beam */}
      <AnimatePresence>
        {submitting && (
          <motion.div
            initial={{ opacity: 0, y: -8, scale: 0.99 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -6, scale: 0.99 }}
            transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
            className="relative overflow-hidden border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 space-y-3"
          >
            <div className="absolute top-0 inset-x-0 h-0.5 bg-slate-100 dark:bg-slate-800 overflow-hidden" aria-hidden="true">
              <div className="h-full w-1/3 bg-slate-900 dark:bg-slate-100 st-scan-sweep" />
            </div>
            <div className="flex items-center justify-between text-xs font-mono text-slate-600 dark:text-slate-300">
              <span>Executing ShadowTrace Pipeline</span>
              <span className="tabular-nums">{Math.min(4, Math.max(1, scanStage + 1))} / 4 stages</span>
            </div>
            <div className="h-1.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
              <motion.div
                initial={{ scaleX: 0.08 }}
                animate={{ scaleX: Math.min(1, (scanStage + 1) / 4) }}
                transition={{ duration: 0.22, ease: EASE_OUT_EXPO }}
                style={{ transformOrigin: 'left center' }}
                className="h-full w-full rounded-full bg-slate-900 dark:bg-slate-100"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
              {SCAN_STAGES.map((stageLabel, idx) => {
                const done = scanStage > idx;
                const current = scanStage === idx;
                return (
                  <motion.div
                    key={stageLabel}
                    animate={{ opacity: done || current ? 1 : 0.45, x: current ? 2 : 0 }}
                    transition={SPRING_SNAPPY}
                    className={`flex items-center gap-2 text-xs font-mono transition-colors ${
                      done
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : current
                          ? 'text-slate-900 dark:text-slate-100 font-semibold'
                          : 'text-slate-400 dark:text-slate-600'
                    }`}
                  >
                    {done ? (
                      <motion.span
                        initial={{ scale: 0, rotate: -45 }}
                        animate={{ scale: 1, rotate: 0 }}
                        transition={SPRING_SNAPPY}
                        className="inline-flex shrink-0"
                      >
                        <Check className="w-3.5 h-3.5" />
                      </motion.span>
                    ) : (
                      <span className="w-3.5 text-center">·</span>
                    )}
                    <span className="truncate">{stageLabel}</span>
                  </motion.div>
                );
              })}
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      <form
        onSubmit={handleSubmit}
        onDragOver={(e) => {
          e.preventDefault();
          setDraggingOver(true);
        }}
        onDragLeave={() => setDraggingOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDraggingOver(false);
          const file = e.dataTransfer.files?.[0];
          if (file) handleFileUpload(file, 'head');
        }}
        className={`border rounded-xl bg-white dark:bg-slate-900 p-6 space-y-6 transition-colors ${
          draggingOver
            ? 'border-slate-900 dark:border-slate-100 ring-2 ring-slate-900/10 dark:ring-slate-100/15'
            : 'border-slate-200 dark:border-slate-800'
        }`}
      >
        {/* Mode & Ecosystem Controls */}
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-100 dark:border-slate-800">
          <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-800">
            {([
              ['lockfile-diff', 'Lockfile Diff'],
              ['source-snippet', 'Package Source'],
              ['workflow-yaml', 'GitHub Workflow'],
            ] as const).map(([mode, label]) => {
              const active = form.mode === mode;
              return (
                <button
                  key={mode}
                  type="button"
                  onClick={() =>
                    setForm((f) => ({
                      ...f,
                      mode,
                      ecosystem:
                        mode === 'workflow-yaml'
                          ? 'github-actions'
                          : f.ecosystem === 'github-actions'
                            ? 'npm'
                            : f.ecosystem,
                    }))
                  }
                  className={`relative px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'text-slate-900 dark:text-slate-100'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="scanner-mode-tab"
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

          {form.mode !== 'workflow-yaml' && (
            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-500 dark:text-slate-400">Ecosystem:</span>
              <select
                aria-label="Ecosystem"
                value={form.ecosystem}
                onChange={(e) => setForm((f) => ({ ...f, ecosystem: e.target.value as Ecosystem }))}
                className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
              >
                <option value="npm">npm (package-lock.json / JS)</option>
                <option value="pypi">PyPI (requirements.txt / poetry.lock / Python)</option>
              </select>
            </div>
          )}
        </div>

        {/* Service & Exposure Context */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Target Project</span>
            <input
              type="text"
              value={form.projectName}
              onChange={(e) => setForm((f) => ({ ...f, projectName: e.target.value }))}
              className="w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
            />
          </label>
          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Importing Module</span>
            <input
              type="text"
              value={form.moduleName}
              onChange={(e) => setForm((f) => ({ ...f, moduleName: e.target.value }))}
              className="w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
            />
          </label>
          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">PR / Scan Title</span>
            <input
              type="text"
              value={form.prTitle}
              onChange={(e) => setForm((f) => ({ ...f, prTitle: e.target.value }))}
              className="w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
            />
          </label>
        </div>

        {form.mode !== 'lockfile-diff' && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                {form.mode === 'workflow-yaml' ? 'Workflow Path' : 'Package Name'}
              </span>
              <input
                type="text"
                value={form.packageName ?? ''}
                onChange={(e) => setForm((f) => ({ ...f, packageName: e.target.value }))}
                placeholder="e.g. reqeusts-auth"
                className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Version</span>
              <input
                type="text"
                value={form.packageVersion ?? ''}
                onChange={(e) => setForm((f) => ({ ...f, packageVersion: e.target.value }))}
                placeholder="e.g. 2.0.4"
                className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
              />
            </label>
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Previous Version (Optional Diff)
              </span>
              <input
                type="text"
                value={form.previousVersion ?? ''}
                onChange={(e) => setForm((f) => ({ ...f, previousVersion: e.target.value }))}
                placeholder="e.g. 2.0.3"
                className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
              />
            </label>
          </div>
        )}

        {/* Code / Lockfile Input Areas */}
        {form.mode === 'lockfile-diff' ? (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Base Lockfile (main branch)
                </span>
                <input
                  ref={baseFileInputRef}
                  type="file"
                  accept=".json,.txt,.lock"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) handleFileUpload(file, 'base');
                    e.target.value = '';
                  }}
                />
                <button
                  type="button"
                  onClick={() => baseFileInputRef.current?.click()}
                  className="text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 underline"
                >
                  Load base file
                </button>
              </div>
              <textarea
                rows={11}
                aria-label="Base Lockfile"
                value={form.baseContent ?? ''}
                onChange={(e) => setForm((f) => ({ ...f, baseContent: e.target.value }))}
                placeholder="Paste base package-lock.json or requirements.txt..."
                className="w-full p-3 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
              />
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Head Lockfile (pull request branch)
                </span>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 underline"
                >
                  Load head file (or drop anywhere)
                </button>
              </div>
              <textarea
                rows={11}
                aria-label="Head Lockfile"
                value={form.headContent}
                onChange={(e) => setForm((f) => ({ ...f, headContent: e.target.value }))}
                placeholder="Paste head package-lock.json or requirements.txt..."
                className="w-full p-3 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
              />
            </div>
          </div>
        ) : (
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
              {form.mode === 'workflow-yaml'
                ? 'GitHub Actions Workflow YAML'
                : 'Package Source Code (Analyzed Statically — Never Executed)'}
            </span>
            <textarea
              rows={12}
              value={form.headContent}
              onChange={(e) => setForm((f) => ({ ...f, headContent: e.target.value }))}
              className="w-full p-3 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
            />
          </label>
        )}

        {/* Real-Time Pre-Flight Static Telemetry Strip with Animated Entropy Meter */}
        <div className="px-4 py-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/70 space-y-2.5 text-xs font-mono">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-600 dark:text-slate-400 tabular-nums">
              <span className="font-semibold text-slate-900 dark:text-slate-100">Live Pre-Flight:</span>
              <span>{livePreflight.itemsLabel}</span>
              <span>
                Entropy <AnimatedNumber value={livePreflight.entropy} decimals={2} />
              </span>
              <motion.span
                key={livePreflight.ruleCount}
                initial={{ scale: 0.9, opacity: 0.6 }}
                animate={{ scale: 1, opacity: 1 }}
                transition={SPRING_SNAPPY}
                className={
                  livePreflight.ruleCount > 0
                    ? 'text-red-600 dark:text-red-400 font-semibold'
                    : 'text-emerald-600 dark:text-emerald-400 font-semibold'
                }
              >
                {livePreflight.ruleCount} live signal{livePreflight.ruleCount === 1 ? '' : 's'}
              </motion.span>
              {livePreflight.integrityMismatches > 0 && (
                <span className="text-red-600 dark:text-red-400 font-semibold">
                  {livePreflight.integrityMismatches} SHA mismatch
                </span>
              )}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-md">
              {livePreflight.capabilities.length > 0
                ? `Capabilities: ${livePreflight.capabilities.join(', ')}`
                : 'Static parser active · zero untrusted code executed'}
            </div>
          </div>
          <AnimatedScaleBar
            pct={Math.min(100, (livePreflight.entropy / 6.5) * 100)}
            trackClassName="h-1 w-full rounded-full bg-slate-200/80 dark:bg-slate-800 overflow-hidden"
            barClassName={
              livePreflight.entropy >= 4.7 || livePreflight.ruleCount > 0
                ? 'bg-red-500 dark:bg-red-400'
                : livePreflight.entropy >= 3.8
                  ? 'bg-amber-500 dark:bg-amber-400'
                  : 'bg-emerald-500 dark:bg-emerald-400'
            }
          />
        </div>

        {/* Exposure Attributes & Submit */}
        <div className="pt-4 border-t border-slate-100 dark:border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-6 text-xs text-slate-700 dark:text-slate-300">
            <div className="flex items-center gap-2">
              <span>Module Criticality:</span>
              <div className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
                {[1, 2, 3, 4, 5].map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    onClick={() => setForm((f) => ({ ...f, criticality: lvl }))}
                    className={`px-2 py-0.5 rounded text-xs font-mono tabular-nums transition-colors ${
                      form.criticality === lvl
                        ? 'bg-emerald-600 text-white font-semibold'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    C{lvl}
                  </button>
                ))}
              </div>
            </div>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={form.internetFacing}
                onChange={(e) => setForm((f) => ({ ...f, internetFacing: e.target.checked }))}
                className="accent-emerald-600"
              />
              <span>Internet Facing</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={form.handlesSecrets}
                onChange={(e) => setForm((f) => ({ ...f, handlesSecrets: e.target.checked }))}
                className="accent-emerald-600"
              />
              <span>Handles Secrets</span>
            </label>
          </div>

          <motion.button
            type="submit"
            whileHover={{ y: -1 }}
            whileTap={{ scale: 0.97 }}
            transition={SPRING_SNAPPY}
            disabled={submitting}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg text-xs font-medium bg-emerald-600 text-white hover:bg-emerald-700 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <Play className="w-3.5 h-3.5" />
            {submitting ? 'Running Pipeline...' : 'Run Static Scan & Gate'}
          </motion.button>
        </div>

        {error && (
          <p role="alert" className="text-xs font-medium text-red-600 dark:text-red-400">
            {error}
          </p>
        )}
      </form>
    </div>
  );
}
