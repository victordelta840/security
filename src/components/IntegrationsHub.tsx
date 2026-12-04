import { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  Download,
  Package,
  Search,
  Terminal,
  Workflow,
} from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { shadowtraceApi, type PackageDirectoryItem } from '../api/client';
import type { PolicyConfig, ScanRecord } from '../types/shadowtrace';
import { AnimatedNumber, EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';

interface IntegrationsHubProps {
  scans: ScanRecord[];
  policy: PolicyConfig;
  policyHash: string;
  onInspectScan: (scanId: string) => void;
  onOpenBlastRadius: (scanId: string) => void;
}

function bandColor(band: PackageDirectoryItem['band']): string {
  if (band === 'CRITICAL') return 'text-red-600 dark:text-red-400 font-semibold';
  if (band === 'HIGH' || band === 'MEDIUM') return 'text-amber-600 dark:text-amber-400 font-semibold';
  return 'text-emerald-600 dark:text-emerald-400 font-semibold';
}

export function IntegrationsHub({
  scans,
  policy,
  policyHash,
  onInspectScan,
  onOpenBlastRadius,
}: IntegrationsHubProps) {
  const [subTab, setSubTab] = useState<'packages' | 'cicd'>('packages');
  const [packages, setPackages] = useState<PackageDirectoryItem[]>([]);
  const [pkgSearch, setPkgSearch] = useState('');
  const [pkgLoading, setPkgLoading] = useState(true);

  const [configKind, setConfigKind] = useState<'github-action' | 'policy-yaml' | 'curl-gate'>('github-action');
  const [githubActionYaml, setGithubActionYaml] = useState('');
  const [policyYaml, setPolicyYaml] = useState('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [cliScanId, setCliScanId] = useState<string>(scans[0]?.id ?? '');
  const [cliOutput, setCliOutput] = useState<string[]>([]);
  const [cliExitCode, setCliExitCode] = useState<number | null>(null);
  const [cliRunning, setCliRunning] = useState(false);

  useEffect(() => {
    let active = true;
    setPkgLoading(true);
    shadowtraceApi
      .listPackages()
      .then((res) => {
        if (!active) return;
        setPackages(res.packages);
      })
      .catch(() => {
        // fallback handled by empty state
      })
      .finally(() => {
        if (active) setPkgLoading(false);
      });
    return () => {
      active = false;
    };
  }, [scans]);

  useEffect(() => {
    let active = true;
    Promise.all([shadowtraceApi.getGithubActionYaml(), shadowtraceApi.getPolicyYaml()])
      .then(([ghYaml, polYaml]) => {
        if (!active) return;
        setGithubActionYaml(ghYaml);
        setPolicyYaml(polYaml);
      })
      .catch(() => {
        // silent fallback
      });
    return () => {
      active = false;
    };
  }, [policyHash]);

  useEffect(() => {
    if (!cliScanId && scans[0]) {
      setCliScanId(scans[0].id);
    }
  }, [scans, cliScanId]);

  const filteredPackages = useMemo(() => {
    const q = pkgSearch.trim().toLowerCase();
    if (!q) return packages;
    return packages.filter(
      (p) =>
        p.purl.toLowerCase().includes(q) ||
        p.name.toLowerCase().includes(q) ||
        p.projectName.toLowerCase().includes(q) ||
        p.ecosystem.toLowerCase().includes(q) ||
        p.capabilities.some((c) => c.toLowerCase().includes(q))
    );
  }, [packages, pkgSearch]);

  const curlGateSnippet = useMemo(() => {
    const origin = typeof window !== 'undefined' ? window.location.origin : 'https://shadowtrace.local';
    return `# ShadowTrace Pre-Commit / CI Gate Script (POSIX exit codes: 0 allow, 10 warn, 20 block, 30 error)
#!/usr/bin/env bash
set -euo pipefail

API_URL="\${SHADOWTRACE_API_URL:-${origin}}"
LOCK_JSON=$(cat package-lock.json)

RESP=$(curl -sSf -X POST "$API_URL/v1/scans" \\
  -H "Content-Type: application/json" \\
  -d "$(jq -n --arg head "$LOCK_JSON" '{
    projectName: "local-repo",
    moduleName: "pre-commit",
    prTitle: "Local CLI supply-chain check",
    ecosystem: "npm",
    mode: "lockfile-diff",
    headContent: $head,
    criticality: 4,
    internetFacing: true,
    handlesSecrets: true
  }')")

DECISION=$(echo "$RESP" | jq -r '.scan.decision')
EXIT_CODE=$(echo "$RESP" | jq -r '.scan.exitCode')
PEAK_P=$(echo "$RESP" | jq -r '.scan.maxPMalicious')

echo "ShadowTrace Gate: $DECISION (P=$PEAK_P, exit=$EXIT_CODE)"
if [ "$EXIT_CODE" -ge 20 ]; then
  exit "$EXIT_CODE"
fi`;
  }, []);

  const activeConfigText =
    configKind === 'github-action'
      ? githubActionYaml
      : configKind === 'policy-yaml'
        ? policyYaml
        : curlGateSnippet;

  const activeConfigFilename =
    configKind === 'github-action'
      ? 'shadowtrace-gate.yml'
      : configKind === 'policy-yaml'
        ? 'shadowtrace.yml'
        : 'shadowtrace-gate.sh';

  const handleCopy = async (text: string, key: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1800);
  };

  const handleDownload = (text: string, filename: string) => {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const runCliSimulation = async () => {
    const target = scans.find((s) => s.id === cliScanId) ?? scans[0];
    if (!target) return;
    setCliRunning(true);
    setCliOutput([]);
    setCliExitCode(null);

    const primary = target.packages[0];
    const lines = [
      `$ shadowtrace gate --repo ${target.repository} --branch ${target.branch} --policy shadowtrace.yml`,
      `[init]  loaded policy_sha256=${policyHash.slice(0, 16)} (tau_warn=${policy.thresholds.tauWarn}, tau_block=${policy.thresholds.tauBlock})`,
      `[diff]  ecosystem=${target.ecosystem} · scanned=${target.totalDependenciesScanned} deps · changed=${target.changedDependencies} · lockfile=${target.lockfileHash.slice(0, 12)}`,
      `[ast]   static capability parser completed: coverage=${(target.astCoverageRatio * 100).toFixed(1)}% · untrusted_exec=0`,
      `[ml]    peak P(malicious)=${(target.maxPMalicious * 100).toFixed(1)}% (${target.maxRiskBand}) · target=${primary?.purl ?? 'n/a'}`,
      `[graph] affected=${target.blastRadius.affectedProjectCount} project(s), ${target.blastRadius.affectedModuleCount} module(s) · impact=${(target.blastRadius.impactScore * 100).toFixed(0)}% · composite=${(target.maxCompositeRisk * 100).toFixed(1)}%`,
      `[audit] sealed decision in SHA-256 hash chain · scan_id=${target.id} · duration=${target.durationMs}ms`,
      `[gate]  RESULT: ${target.decision} (exit code ${target.exitCode})`,
    ];

    for (let i = 0; i < lines.length; i++) {
      await new Promise((r) => window.setTimeout(r, 90));
      setCliOutput((prev) => [...prev, lines[i]]);
    }
    setCliExitCode(target.exitCode);
    setCliRunning(false);
  };

  const highRiskPkgCount = packages.filter((p) => p.band === 'CRITICAL' || p.band === 'HIGH').length;
  const verifiedProvCount = packages.filter((p) => p.provenanceVerified).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            CI/CD Integrations & Package Registry
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Query Package URL (purl) risk telemetry across scans, simulate POSIX CLI gate runs, and export live GitHub Actions workflows synced to your active policy.
          </p>
        </div>

        <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-800 shrink-0">
          {([
            ['packages', `Package Registry (${packages.length})`],
            ['cicd', 'CI/CD & CLI Gate'],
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
                    layoutId="integrations-subtab"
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

      {/* Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Indexed Package URLs</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            <AnimatedNumber value={packages.length} />
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">High / Critical Risk PURLs</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-red-600 dark:text-red-400">
            <AnimatedNumber value={highRiskPkgCount} />
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Verified Provenance</div>
          <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
            <AnimatedNumber value={verifiedProvCount} /> / {packages.length}
          </div>
        </div>
      </div>

      <AnimatePresence mode="wait">
        {subTab === 'packages' ? (
          <motion.div
            key="packages"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
            className="space-y-4"
          >
            <div className="relative max-w-md">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={pkgSearch}
                onChange={(e) => setPkgSearch(e.target.value)}
                placeholder="Search by purl (pkg:npm/...), capability, or project..."
                aria-label="Search indexed packages"
                className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-slate-900 dark:focus:border-slate-400"
              />
            </div>

            <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                      <th className="py-3 px-4 font-medium">Package URL (purl)</th>
                      <th className="py-3 px-4 font-medium">Project</th>
                      <th className="py-3 px-4 font-medium">Provenance</th>
                      <th className="py-3 px-4 font-medium">Capabilities</th>
                      <th className="py-3 px-4 font-medium text-right">P(malicious)</th>
                      <th className="py-3 px-4 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {pkgLoading ? (
                      <tr>
                        <td colSpan={6} className="py-8 px-4 text-center text-slate-500">
                          Loading indexed package telemetry...
                        </td>
                      </tr>
                    ) : filteredPackages.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-10 px-4 text-center text-slate-500">
                          <Package className="w-5 h-5 mx-auto mb-2 text-slate-400" />
                          No packages match your query.
                        </td>
                      </tr>
                    ) : (
                      filteredPackages.map((item, idx) => (
                        <motion.tr
                          key={item.purl}
                          initial={{ opacity: 0, y: 4 }}
                          animate={{ opacity: 1, y: 0 }}
                          transition={{ duration: 0.2, delay: Math.min(idx * 0.03, 0.2), ease: EASE_OUT_EXPO }}
                          className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                        >
                          <td className="py-3 px-4 font-mono text-slate-900 dark:text-slate-100">
                            <div className="font-semibold">{item.purl}</div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                              {item.ecosystem} · {item.ruleCount} rule hit{item.ruleCount === 1 ? '' : 's'}
                            </div>
                          </td>
                          <td className="py-3 px-4 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                            {item.projectName}
                          </td>
                          <td className="py-3 px-4 font-mono whitespace-nowrap">
                            <span
                              className={
                                item.provenanceVerified
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-amber-600 dark:text-amber-400'
                              }
                            >
                              {item.provenanceVerified ? 'Verified' : 'Unverified'}
                            </span>
                          </td>
                          <td className="py-3 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-400 max-w-xs">
                            {item.capabilities.length > 0 ? item.capabilities.join(', ') : 'None'}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums whitespace-nowrap">
                            <span className={bandColor(item.band)}>
                              {(item.pMalicious * 100).toFixed(1)}% · {item.band}
                            </span>
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-3">
                              <button
                                type="button"
                                onClick={() => onInspectScan(item.scanId)}
                                className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-300 hover:text-slate-950 dark:hover:text-white"
                              >
                                Scan
                                <ArrowRight className="w-3 h-3" />
                              </button>
                              <button
                                type="button"
                                onClick={() => onOpenBlastRadius(item.scanId)}
                                className="font-medium text-slate-500 dark:text-slate-400 hover:text-slate-950 dark:hover:text-white"
                              >
                                Graph
                              </button>
                            </div>
                          </td>
                        </motion.tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </motion.div>
        ) : (
          <motion.div
            key="cicd"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
            className="space-y-6"
          >
            {/* Interactive CLI Gate Simulator */}
            <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-slate-700 dark:text-slate-300" />
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Interactive CI/CD CLI Gate Simulator
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Preview exact pipeline stdout and POSIX exit codes (0 allow · 10 warn · 20 block · 30 error).
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Select scan to simulate"
                    value={cliScanId}
                    onChange={(e) => setCliScanId(e.target.value)}
                    className="px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    {scans.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.projectName} ({s.decision} · exit {s.exitCode})
                      </option>
                    ))}
                  </select>
                  <motion.button
                    type="button"
                    whileTap={{ scale: 0.97 }}
                    disabled={cliRunning || scans.length === 0}
                    onClick={runCliSimulation}
                    className="px-3.5 py-1.5 rounded-lg text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 hover:opacity-90 disabled:opacity-50 whitespace-nowrap"
                  >
                    {cliRunning ? 'Executing...' : 'Simulate Gate Run'}
                  </motion.button>
                </div>
              </div>

              <div className="p-4 bg-slate-950 text-slate-100 font-mono text-xs leading-6 min-h-[168px] overflow-x-auto">
                {cliOutput.length === 0 ? (
                  <div className="text-slate-500">
                    Click &quot;Simulate Gate Run&quot; to inspect the live CLI execution trace and exit code.
                  </div>
                ) : (
                  <div className="space-y-0.5">
                    {cliOutput.map((line, i) => (
                      <motion.div
                        key={i}
                        initial={{ opacity: 0, x: -4 }}
                        animate={{ opacity: 1, x: 0 }}
                        transition={{ duration: 0.14 }}
                        className={
                          line.includes('RESULT: BLOCK')
                            ? 'text-red-400 font-semibold'
                            : line.includes('RESULT: WARN')
                              ? 'text-amber-400 font-semibold'
                              : line.includes('RESULT: ALLOW')
                                ? 'text-emerald-400 font-semibold'
                                : i === 0
                                  ? 'text-slate-100 font-semibold'
                                  : 'text-slate-300'
                        }
                      >
                        {line}
                      </motion.div>
                    ))}
                    {cliExitCode !== null && (
                      <div className="pt-2 text-slate-400">
                        Process exited with status{' '}
                        <span
                          className={
                            cliExitCode >= 20
                              ? 'text-red-400 font-semibold'
                              : cliExitCode === 10
                                ? 'text-amber-400 font-semibold'
                                : 'text-emerald-400 font-semibold'
                          }
                        >
                          {cliExitCode}
                        </span>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Live Policy-Synced Config Exports */}
            <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
                <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-800">
                  {([
                    ['github-action', '.github/workflows/shadowtrace-gate.yml'],
                    ['policy-yaml', 'shadowtrace.yml'],
                    ['curl-gate', 'CLI / Pre-Commit Hook'],
                  ] as const).map(([key, label]) => {
                    const active = configKind === key;
                    return (
                      <button
                        key={key}
                        type="button"
                        onClick={() => setConfigKind(key)}
                        className={`relative px-3 py-1 text-xs font-mono rounded-md transition-colors whitespace-nowrap ${
                          active
                            ? 'text-slate-900 dark:text-slate-100 font-medium'
                            : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                        }`}
                      >
                        {active && (
                          <motion.span
                            layoutId="cicd-config-tab"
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

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleCopy(activeConfigText, configKind)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                  >
                    {copiedKey === configKind ? (
                      <Check className="w-3.5 h-3.5 text-emerald-600" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    {copiedKey === configKind ? 'Copied' : 'Copy'}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownload(activeConfigText, activeConfigFilename)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 hover:opacity-90"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download
                  </button>
                </div>
              </div>

              <div className="px-5 py-2.5 border-b border-slate-100 dark:border-slate-800/80 flex items-center gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                <Workflow className="w-3.5 h-3.5" />
                <span>
                  Auto-synced to active policy_sha256={policyHash.slice(0, 14)} · All GitHub Actions pinned to 40-char commit SHAs (zero ST-CI-001 alerts).
                </span>
              </div>

              <AnimatePresence mode="wait">
                <motion.pre
                  key={configKind}
                  initial={{ opacity: 0, y: 4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -4 }}
                  transition={{ duration: 0.16, ease: EASE_OUT_EXPO }}
                  className="p-5 text-xs font-mono text-slate-800 dark:text-slate-200 bg-slate-50 dark:bg-slate-950 overflow-auto max-h-96 leading-relaxed"
                >
                  {activeConfigText || 'Loading configuration...'}
                </motion.pre>
              </AnimatePresence>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
