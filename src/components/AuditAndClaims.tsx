import { useState } from 'react';
import { Download, RotateCcw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import type {
  AuditRecord,
  AuditVerificationResult,
  ClaimMatrixRow,
} from '../types/shadowtrace';
import { EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';

interface AuditAndClaimsProps {
  records: AuditRecord[];
  verification: AuditVerificationResult;
  tampered: boolean;
  claims: ClaimMatrixRow[];
  onVerify: () => Promise<AuditVerificationResult>;
  onTamperDemo: () => Promise<void>;
  onRestoreDemo: () => Promise<void>;
}

function statusClass(status: ClaimMatrixRow['status']): string {
  if (status === 'VERIFIED') return 'text-emerald-600 dark:text-emerald-400 font-semibold';
  if (status === 'PARTIAL') return 'text-amber-600 dark:text-amber-400 font-semibold';
  return 'text-slate-500 dark:text-slate-400 font-semibold';
}

export function AuditAndClaims({
  records,
  verification,
  tampered,
  claims,
  onVerify,
  onTamperDemo,
  onRestoreDemo,
}: AuditAndClaimsProps) {
  const [subTab, setSubTab] = useState<'audit' | 'claims'>('audit');
  const [busy, setBusy] = useState(false);
  const [waveBlockIndex, setWaveBlockIndex] = useState<number | null>(null);
  const [shakeKey, setShakeKey] = useState(0);

  const runVerifyWithWave = async () => {
    setBusy(true);
    try {
      // Cascade verification highlight sequentially across visible blocks
      const ordered = [...records].map((r) => r.index);
      for (const blockIdx of ordered) {
        setWaveBlockIndex(blockIdx);
        await new Promise((r) => window.setTimeout(r, 70));
      }
      const freshRes = await onVerify();
      if (!freshRes.valid) setShakeKey((k) => k + 1);
    } finally {
      setWaveBlockIndex(null);
      setBusy(false);
    }
  };

  const runTamper = async () => {
    setBusy(true);
    try {
      await onTamperDemo();
      setShakeKey((k) => k + 1);
    } finally {
      setBusy(false);
    }
  };

  const runRestore = async () => {
    setBusy(true);
    try {
      await onRestoreDemo();
    } finally {
      setBusy(false);
    }
  };

  const downloadAudit = (format: 'jsonl' | 'csv') => {
    let content = '';
    if (format === 'jsonl') {
      content = [...records]
        .reverse()
        .map((r) => JSON.stringify(r))
        .join('\n');
    } else {
      const csvEscape = (val: string | number) => {
        const s = String(val);
        const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
        return `"${safe.replace(/"/g, '""')}"`;
      };
      const header = 'index,timestamp,eventType,scanId,actor,decision,exitCode,prevHash,recordHash';
      const rows = [...records]
        .reverse()
        .map((r) =>
          [
            r.index,
            r.timestamp,
            r.eventType,
            r.scanId ?? '',
            r.actor,
            r.decision,
            r.exitCode,
            r.prevHash,
            r.recordHash,
          ]
            .map(csvEscape)
            .join(',')
        );
      content = [header, ...rows].join('\n');
    }
    const blob = new Blob([content], { type: format === 'csv' ? 'text/csv' : 'application/x-ndjson' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `shadowtrace-audit-chain.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Audit Chain & Verification Matrix
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Append-only SHA-256 hash-chained decision ledger and evidence-backed claims matrix.
          </p>
        </div>

        <div className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-800">
          {([
            ['audit', `SHA-256 Audit Trail (${records.length})`],
            ['claims', `Claims Matrix (${claims.length})`],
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
                    layoutId="audit-claims-tab"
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
        {subTab === 'audit' ? (
          <motion.div
            key="audit"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
            className="space-y-6"
          >
            {/* Verification Banner with horizontal tamper micro-shake */}
            <motion.div
              key={`banner-${verification.valid}-${shakeKey}`}
              animate={!verification.valid ? { x: [0, -6, 6, -4, 4, 0] } : { x: 0 }}
              transition={{ duration: 0.36, ease: EASE_OUT_EXPO }}
              className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-sm font-semibold">
                  {verification.valid ? (
                    <>
                      <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                      <span className="text-emerald-700 dark:text-emerald-400">
                        Hash Chain Verified ({verification.totalRecords} records)
                      </span>
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400 shrink-0" />
                      <span className="text-red-600 dark:text-red-400">
                        Integrity Failure Detected at Block #{verification.brokenAtIndex}
                      </span>
                    </>
                  )}
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 font-mono">
                  {verification.valid
                    ? `Every record_hash matches SHA-256(canonical_json + prev_hash) · Verified ${verification.checkedAt}`
                    : verification.reason}
                </p>
                {!verification.valid && verification.expectedHash && (
                  <p className="text-[11px] font-mono text-red-600 dark:text-red-400 break-all">
                    Expected: {verification.expectedHash.slice(0, 32)}… · Stored: {verification.actualHash?.slice(0, 32)}…
                  </p>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <motion.button
                  type="button"
                  whileTap={{ scale: 0.97 }}
                  disabled={busy}
                  onClick={runVerifyWithWave}
                  className="px-3.5 py-2 rounded-lg text-xs font-medium bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-950 hover:opacity-90 disabled:opacity-50 whitespace-nowrap"
                >
                  {waveBlockIndex !== null ? `Verifying #${waveBlockIndex}...` : 'Verify Chain'}
                </motion.button>
                {!tampered ? (
                  <motion.button
                    type="button"
                    whileTap={{ scale: 0.97 }}
                    disabled={busy}
                    onClick={runTamper}
                    className="px-3.5 py-2 rounded-lg text-xs font-medium border border-red-200 dark:border-red-900/60 text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 whitespace-nowrap"
                  >
                    Simulate Tampering
                  </motion.button>
                ) : (
                  <motion.button
                    type="button"
                    whileTap={{ scale: 0.97 }}
                    disabled={busy}
                    onClick={runRestore}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    Restore Record
                  </motion.button>
                )}
                <button
                  type="button"
                  onClick={() => downloadAudit('jsonl')}
                  className="inline-flex items-center gap-1 px-3 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  JSONL
                </button>
                <button
                  type="button"
                  onClick={() => downloadAudit('csv')}
                  className="inline-flex items-center gap-1 px-3 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  CSV
                </button>
              </div>
            </motion.div>

            {/* Audit Ledger Table with sequential SHA-256 wave highlighting */}
            <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                      <th className="py-3 px-4 font-medium">Block</th>
                      <th className="py-3 px-4 font-medium">Timestamp (UTC)</th>
                      <th className="py-3 px-4 font-medium">Event & Decision</th>
                      <th className="py-3 px-4 font-medium">Summary</th>
                      <th className="py-3 px-4 font-medium">Prev Hash → Record Hash (SHA-256)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {records.map((rec, idx) => {
                      const isBroken = !verification.valid && verification.brokenAtIndex === rec.index;
                      const isScanningWave = waveBlockIndex === rec.index;
                      return (
                        <motion.tr
                          key={rec.index}
                          initial={{ opacity: 0, y: 4 }}
                          animate={{ opacity: 1, y: 0 }}
                          transition={{ duration: 0.22, delay: Math.min(idx * 0.03, 0.2), ease: EASE_OUT_EXPO }}
                          className={`transition-colors duration-150 ${
                            isBroken
                              ? 'bg-red-50/70 dark:bg-red-950/25'
                              : isScanningWave
                                ? 'bg-emerald-50/80 dark:bg-emerald-950/30'
                                : ''
                          }`}
                        >
                          <td className="py-3 px-4 font-mono tabular-nums text-slate-900 dark:text-slate-100 font-semibold">
                            #{rec.index}
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {rec.timestamp.replace('T', ' ').slice(0, 19)}
                          </td>
                          <td className="py-3 px-4 font-mono whitespace-nowrap">
                            <span className="text-slate-700 dark:text-slate-300">{rec.eventType}</span>
                            {' · '}
                            <span
                              className={
                                rec.decision === 'BLOCK'
                                  ? 'text-red-600 dark:text-red-400 font-semibold'
                                  : rec.decision === 'WARN'
                                    ? 'text-amber-600 dark:text-amber-400 font-semibold'
                                    : 'text-emerald-600 dark:text-emerald-400 font-semibold'
                              }
                            >
                              {rec.decision}
                            </span>
                          </td>
                          <td className="py-3 px-4 text-slate-700 dark:text-slate-300 max-w-md">
                            {rec.summary}
                          </td>
                          <td className="py-3 px-4 font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {rec.prevHash.slice(0, 10)}… →{' '}
                            <span
                              className={
                                isBroken
                                  ? 'text-red-600 dark:text-red-400 font-semibold'
                                  : isScanningWave
                                    ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                                    : 'text-slate-900 dark:text-slate-200'
                              }
                            >
                              {rec.recordHash.slice(0, 14)}…
                            </span>
                          </td>
                        </motion.tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </motion.div>
        ) : (
          <motion.div
            key="claims"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
            className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Evidence-Based Claims Matrix
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Every project capability claim is mapped to its implementing module, measured evidence, honest status, and verified presentation wording.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-900">
                    <th className="py-3 px-5 font-medium">Claim & Module</th>
                    <th className="py-3 px-4 font-medium">Status</th>
                    <th className="py-3 px-4 font-medium">Measured Value</th>
                    <th className="py-3 px-5 font-medium">Verified Slide Wording</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {claims.map((row) => (
                    <tr key={row.claim}>
                      <td className="py-3.5 px-5 align-top max-w-xs">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          {row.claim}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {row.module}
                        </div>
                        <p className="mt-1 text-slate-500 dark:text-slate-400 leading-relaxed">
                          {row.definition}
                        </p>
                      </td>
                      <td className="py-3.5 px-4 align-top font-mono whitespace-nowrap">
                        <span className={statusClass(row.status)}>{row.status}</span>
                      </td>
                      <td className="py-3.5 px-4 align-top font-mono text-slate-700 dark:text-slate-300 max-w-xs leading-relaxed">
                        {row.measuredValue}
                      </td>
                      <td className="py-3.5 px-5 align-top text-slate-700 dark:text-slate-300 max-w-sm leading-relaxed">
                        {row.recommendedSlideWording}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
