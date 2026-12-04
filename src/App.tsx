import { useCallback, useEffect, useRef, useState } from 'react';
import { AnimatePresence, LayoutGroup, MotionConfig, motion } from 'motion/react';
import { shadowtraceApi } from './api/client';
import { AiSecurityChat, type ChatMessage, type ShieldToggles } from './components/AiSecurityChat';
import { AuditAndClaims } from './components/AuditAndClaims';
import { BlastRadiusGraph } from './components/BlastRadiusGraph';
import { CommandPalette } from './components/CommandPalette';
import { EvaluationLab } from './components/EvaluationLab';
import { IntegrationsHub } from './components/IntegrationsHub';
import { LiveScanner } from './components/LiveScanner';
import { EASE_OUT_EXPO, SPRING_SNAPPY } from './components/MotionPrimitives';
import { PolicyManager } from './components/PolicyManager';
import { ScanInspector } from './components/ScanInspector';
import { ScansOverview } from './components/ScansOverview';
import { Sidebar, type WorkspaceTab } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { CLAIMS_MATRIX, DEFAULT_POLICY } from './engine/seed';
import type {
  AuditRecord,
  AuditVerificationResult,
  ClaimMatrixRow,
  PolicyConfig,
  ScanRecord,
} from './types/shadowtrace';

const THEME_STORAGE_KEY = 'shadowtrace.theme';
const SHIELDS_STORAGE_KEY = 'shadowtrace.shields';

const DEFAULT_SHIELDS: ShieldToggles = {
  lockfileIntegrity: true,
  installHookGuard: true,
  typosquatShield: true,
  workflowFirewall: true,
};

export default function App() {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('scans');
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(THEME_STORAGE_KEY) === 'dark';
    } catch {
      return false;
    }
  });
  const [shields, setShields] = useState<ShieldToggles>(() => {
    try {
      const raw = window.localStorage.getItem(SHIELDS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<ShieldToggles>;
        return {
          lockfileIntegrity: parsed.lockfileIntegrity ?? true,
          installHookGuard: parsed.installHookGuard ?? true,
          typosquatShield: parsed.typosquatShield ?? true,
          workflowFirewall: parsed.workflowFirewall ?? true,
        };
      }
    } catch {
      // fallback to defaults
    }
    return DEFAULT_SHIELDS;
  });

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [aiDrawerOpen, setAiDrawerOpen] = useState(false);
  const [aiMessages, setAiMessages] = useState<ChatMessage[]>([]);
  const [pendingAiPrompt, setPendingAiPrompt] = useState<string | null>(null);

  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [graphScanId, setGraphScanId] = useState<string | null>(null);

  const [policy, setPolicy] = useState<PolicyConfig>(DEFAULT_POLICY);
  const [policyHash, setPolicyHash] = useState<string>('');
  const [auditRecords, setAuditRecords] = useState<AuditRecord[]>([]);
  const [auditVerification, setAuditVerification] = useState<AuditVerificationResult>({
    valid: true,
    totalRecords: 0,
    checkedAt: new Date().toISOString(),
  });
  const [auditTampered, setAuditTampered] = useState(false);
  const [claims, setClaims] = useState<ClaimMatrixRow[]>(CLAIMS_MATRIX);

  const [loading, setLoading] = useState(true);
  const [quickScanning, setQuickScanning] = useState(false);
  const [lastQuickScanAt, setLastQuickScanAt] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<{ id: number; message: string } | null>(null);

  const toastCounterRef = useRef(0);
  const toastTimerRef = useRef<number | null>(null);

  const pushToast = useCallback((message: string) => {
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastCounterRef.current += 1;
    const id = toastCounterRef.current;
    setToast({ id, message });
    toastTimerRef.current = window.setTimeout(() => {
      setToast((curr) => (curr?.id === id ? null : curr));
      toastTimerRef.current = null;
    }, 3000);
  }, []);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // ignore storage quota errors
    }
  }, [darkMode]);

  useEffect(() => {
    try {
      window.localStorage.setItem(SHIELDS_STORAGE_KEY, JSON.stringify(shields));
    } catch {
      // ignore storage quota errors
    }
  }, [shields]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandPaletteOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const refreshAudit = useCallback(async () => {
    try {
      const auditRes = await shadowtraceApi.getAudit();
      setAuditRecords(auditRes.records);
      setAuditVerification(auditRes.verification);
      setAuditTampered(auditRes.tampered);
    } catch {
      // ignore background refresh error
    }
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [scansRes, policyRes, auditRes, claimsRes] = await Promise.all([
        shadowtraceApi.listScans(),
        shadowtraceApi.getPolicy(),
        shadowtraceApi.getAudit(),
        shadowtraceApi.getClaims(),
      ]);
      setScans(scansRes.scans);
      setPolicy(policyRes.policy);
      setPolicyHash(policyRes.policyHash);
      setAuditRecords(auditRes.records);
      setAuditVerification(auditRes.verification);
      setAuditTampered(auditRes.tampered);
      setClaims(claimsRes.claims);
      setGraphScanId((prev) => prev ?? scansRes.scans[0]?.id ?? null);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach ShadowTrace API');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const selectedScan = scans.find((s) => s.id === selectedScanId) ?? null;
  const activeGraphScan = scans.find((s) => s.id === graphScanId) ?? scans[0] ?? null;
  const activeShieldCount = Object.values(shields).filter(Boolean).length;

  const handleToggleShield = (key: keyof ShieldToggles) => {
    setShields((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      const labelMap: Record<keyof ShieldToggles, string> = {
        lockfileIntegrity: 'Lockfile Integrity Shield',
        installHookGuard: 'Install-Hook Guard',
        typosquatShield: 'Typosquat & Confusion Shield',
        workflowFirewall: 'CI/CD Workflow Firewall',
      };
      pushToast(`${labelMap[key]} ${next[key] ? 'enabled' : 'paused'}.`);
      return next;
    });
  };

  const handleRunQuickScan = async () => {
    setQuickScanning(true);
    try {
      const [reevalRes, verifyRes] = await Promise.all([
        shadowtraceApi.reevaluateAllScans(),
        shadowtraceApi.verifyAudit(),
      ]);
      setScans(reevalRes.scans);
      setAuditVerification(verifyRes.verification);
      setAuditTampered(verifyRes.tampered);
      await refreshAudit();
      const stamp = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      setLastQuickScanAt(stamp);
      const blocked = reevalRes.scans.filter((s) => s.decision === 'BLOCK').length;
      pushToast(
        `Quick Scan complete: ${reevalRes.scans.length} repos checked · ${blocked} quarantined · chain ${verifyRes.verification.valid ? 'verified' : 'ALERT'}.`
      );
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Quick Scan failed');
    } finally {
      setQuickScanning(false);
    }
  };

  const handleAskAi = (prompt?: string) => {
    if (prompt) {
      setPendingAiPrompt(prompt);
    }
    if (activeTab !== 'ai-advisor') {
      setAiDrawerOpen(true);
    }
  };

  const handleSelectTab = (tab: WorkspaceTab) => {
    setActiveTab(tab);
    if (tab === 'ai-advisor') {
      setAiDrawerOpen(false);
    }
    if (tab !== 'scans') {
      setSelectedScanId(null);
    }
  };

  const handleScanComplete = async (newScan: ScanRecord) => {
    setScans((prev) => [newScan, ...prev]);
    setSelectedScanId(newScan.id);
    setGraphScanId(newScan.id);
    setActiveTab('scans');
    await refreshAudit();
    pushToast(`Scan sealed: ${newScan.projectName} -> ${newScan.decision} (exit ${newScan.exitCode})`);
  };

  const handleScanUpdated = async (updated: ScanRecord) => {
    setScans((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
    await refreshAudit();
    pushToast(`Re-evaluated ${updated.projectName} -> ${updated.decision} (exit ${updated.exitCode})`);
  };

  const handleScanDeleted = async (deletedId: string) => {
    setScans((prev) => {
      const next = prev.filter((s) => s.id !== deletedId);
      setGraphScanId((curr) => (curr === deletedId ? next[0]?.id ?? null : curr));
      return next;
    });
    setSelectedScanId(null);
    await refreshAudit();
    pushToast('Scan archived and recorded in SHA-256 audit ledger.');
  };

  const handleAllScansUpdated = async (updatedScans: ScanRecord[]) => {
    setScans(updatedScans);
    await refreshAudit();
    pushToast(`Batch re-evaluated ${updatedScans.length} scans under active policy.`);
  };

  const handlePolicyUpdated = async (nextPolicy: PolicyConfig, nextHash: string) => {
    setPolicy(nextPolicy);
    setPolicyHash(nextHash);
    await refreshAudit();
    pushToast(`Policy updated (sha256 ${nextHash.slice(0, 10)}).`);
  };

  const handleVerifyAudit = async (): Promise<AuditVerificationResult> => {
    const res = await shadowtraceApi.verifyAudit();
    setAuditVerification(res.verification);
    setAuditTampered(res.tampered);
    pushToast(
      res.verification.valid
        ? `SHA-256 chain verified (${res.verification.totalRecords} blocks intact).`
        : `Tamper detected at block #${res.verification.brokenAtIndex}.`
    );
    return res.verification;
  };

  const handleTamperDemo = async () => {
    const res = await shadowtraceApi.tamperAuditDemo();
    setAuditRecords(res.records);
    setAuditVerification(res.verification);
    setAuditTampered(res.tampered);
    pushToast('Simulated record tampering — integrity mismatch detected.');
  };

  const handleRestoreDemo = async () => {
    const res = await shadowtraceApi.restoreAuditDemo();
    setAuditRecords(res.records);
    setAuditVerification(res.verification);
    setAuditTampered(res.tampered);
    pushToast('Original audit block restored and re-verified.');
  };

  const handleResetDemo = async () => {
    const res = await shadowtraceApi.resetWorkspaceDemo();
    setScans(res.scans);
    setPolicy(res.policy);
    setPolicyHash(res.policyHash);
    setSelectedScanId(null);
    setGraphScanId(res.scans[0]?.id ?? null);
    setShields(DEFAULT_SHIELDS);
    setActiveTab('scans');
    await refreshAudit();
    pushToast('Workspace restored to deterministic inert baseline.');
  };

  const breadcrumbs = (() => {
    if (activeTab === 'scans' && selectedScan) {
      return [
        { label: 'ShadowTrace', onClick: () => setSelectedScanId(null) },
        { label: 'Protection Home', onClick: () => setSelectedScanId(null) },
        { label: `${selectedScan.projectName}${selectedScan.prNumber ? ` #${selectedScan.prNumber}` : ''}` },
      ];
    }
    const labelMap: Record<WorkspaceTab, string> = {
      scans: 'Protection Home',
      scanner: 'Quick & Custom Scan',
      'ai-advisor': 'AI Security Chat',
      'blast-radius': 'Blast Radius',
      evaluation: 'Evaluation Lab',
      policy: 'Shield Policy',
      integrations: 'CI/CD & Registry',
      audit: 'Audit & Claims',
    };
    return [
      { label: 'ShadowTrace', onClick: () => handleSelectTab('scans') },
      { label: labelMap[activeTab] },
    ];
  })();

  const blockedCount = scans.filter((s) => s.decision === 'BLOCK').length;
  const viewKey = activeTab === 'scans' && selectedScan ? `scan-${selectedScan.id}` : activeTab;

  return (
    <MotionConfig reducedMotion="user">
      <LayoutGroup>
        <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
          <Sidebar
            activeTab={activeTab}
            onSelectTab={handleSelectTab}
            darkMode={darkMode}
            onToggleDarkMode={() => setDarkMode((d) => !d)}
            blockedCount={blockedCount}
            auditValid={auditVerification.valid}
            activeShieldCount={activeShieldCount}
            mobileOpen={mobileMenuOpen}
            onCloseMobile={() => setMobileMenuOpen(false)}
          />

          <div className="flex-1 flex flex-col min-w-0">
            <TopBar
              breadcrumbs={breadcrumbs}
              onOpenMobileMenu={() => setMobileMenuOpen(true)}
              onOpenCommandPalette={() => setCommandPaletteOpen(true)}
              onToggleAiDrawer={() => {
                if (activeTab === 'ai-advisor') return;
                setAiDrawerOpen((v) => !v);
              }}
              aiDrawerOpen={aiDrawerOpen || activeTab === 'ai-advisor'}
              onNewScan={() => {
                setSelectedScanId(null);
                setActiveTab('scanner');
              }}
            />

            <main className="flex-1 p-5 sm:p-6 lg:p-8 max-w-[1400px] w-full mx-auto">
              {error && (
                <motion.div
                  initial={{ opacity: 0, y: -6 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
                  role="alert"
                  className="mb-6 px-4 py-3 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300 flex items-center justify-between gap-4"
                >
                  <span>{error}</span>
                  <button
                    type="button"
                    onClick={() => void refreshAll()}
                    className="font-medium underline whitespace-nowrap"
                  >
                    Retry
                  </button>
                </motion.div>
              )}

              <AnimatePresence mode="wait">
                <motion.div
                  key={viewKey}
                  initial={{ opacity: 0, y: 10, scale: 0.994 }}
                  animate={{ opacity: 1, y: 0, scale: 1 }}
                  exit={{ opacity: 0, y: -5, scale: 0.996 }}
                  transition={{ duration: 0.21, ease: EASE_OUT_EXPO }}
                >
                  {activeTab === 'scans' && !selectedScan && (
                    <ScansOverview
                      scans={scans}
                      auditValid={auditVerification.valid}
                      auditCount={auditRecords.length}
                      loading={loading}
                      shields={shields}
                      quickScanning={quickScanning}
                      lastQuickScanAt={lastQuickScanAt}
                      onToggleShield={handleToggleShield}
                      onRunQuickScan={handleRunQuickScan}
                      onSelectScan={(scan) => setSelectedScanId(scan.id)}
                      onOpenScanner={() => setActiveTab('scanner')}
                      onOpenAudit={() => setActiveTab('audit')}
                      onAskAi={handleAskAi}
                    />
                  )}

                  {activeTab === 'scans' && selectedScan && (
                    <ScanInspector
                      scan={selectedScan}
                      onBack={() => setSelectedScanId(null)}
                      onScanUpdated={handleScanUpdated}
                      onScanDeleted={handleScanDeleted}
                      onPolicyUpdated={handlePolicyUpdated}
                      onAskAi={handleAskAi}
                      onOpenBlastRadius={(scanId) => {
                        setGraphScanId(scanId);
                        setActiveTab('blast-radius');
                      }}
                    />
                  )}

                  {activeTab === 'scanner' && (
                    <LiveScanner onScanComplete={handleScanComplete} />
                  )}

                  {activeTab === 'ai-advisor' && (
                    <AiSecurityChat
                      mode="page"
                      scans={scans}
                      selectedScan={selectedScan}
                      activeView={activeTab}
                      policy={policy}
                      auditVerification={auditVerification}
                      shields={shields}
                      messages={aiMessages}
                      setMessages={setAiMessages}
                      pendingPrompt={pendingAiPrompt}
                      onConsumePendingPrompt={() => setPendingAiPrompt(null)}
                      onInspectScan={(scan) => {
                        setSelectedScanId(scan.id);
                        setActiveTab('scans');
                      }}
                    />
                  )}

                  {activeTab === 'blast-radius' &&
                    (activeGraphScan ? (
                      <BlastRadiusGraph
                        scans={scans}
                        selectedScan={activeGraphScan}
                        policy={policy}
                        onSelectScanId={(id) => setGraphScanId(id)}
                      />
                    ) : (
                      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-10 text-center space-y-3">
                        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                          No Scans Available for Blast-Radius Mapping
                        </h2>
                        <p className="text-xs text-slate-500 dark:text-slate-400">
                          Run a live scan or restore the inert baseline scans to inspect upstream exposure paths.
                        </p>
                        <div className="flex items-center justify-center gap-2 pt-2">
                          <button
                            type="button"
                            onClick={() => setActiveTab('scanner')}
                            className="px-4 py-2 rounded-lg text-xs font-medium bg-emerald-600 text-white hover:bg-emerald-700"
                          >
                            Run Live Scan
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleResetDemo()}
                            className="px-4 py-2 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                          >
                            Restore Baseline
                          </button>
                        </div>
                      </div>
                    ))}

                  {activeTab === 'evaluation' && (
                    <EvaluationLab onClaimsUpdated={(nextClaims) => setClaims(nextClaims)} />
                  )}

                  {activeTab === 'policy' && (
                    <PolicyManager
                      policy={policy}
                      policyHash={policyHash}
                      scans={scans}
                      onPolicyUpdated={handlePolicyUpdated}
                      onAllScansUpdated={handleAllScansUpdated}
                    />
                  )}

                  {activeTab === 'integrations' && (
                    <IntegrationsHub
                      scans={scans}
                      policy={policy}
                      policyHash={policyHash}
                      onInspectScan={(scanId) => {
                        setSelectedScanId(scanId);
                        setActiveTab('scans');
                      }}
                      onOpenBlastRadius={(scanId) => {
                        setGraphScanId(scanId);
                        setActiveTab('blast-radius');
                      }}
                    />
                  )}

                  {activeTab === 'audit' && (
                    <AuditAndClaims
                      records={auditRecords}
                      verification={auditVerification}
                      tampered={auditTampered}
                      claims={claims}
                      onVerify={handleVerifyAudit}
                      onTamperDemo={handleTamperDemo}
                      onRestoreDemo={handleRestoreDemo}
                    />
                  )}
                </motion.div>
              </AnimatePresence>
            </main>
          </div>

          <AiSecurityChat
            mode="drawer"
            open={aiDrawerOpen && activeTab !== 'ai-advisor'}
            onClose={() => setAiDrawerOpen(false)}
            scans={scans}
            selectedScan={selectedScan}
            activeView={activeTab}
            policy={policy}
            auditVerification={auditVerification}
            shields={shields}
            messages={aiMessages}
            setMessages={setAiMessages}
            pendingPrompt={pendingAiPrompt}
            onConsumePendingPrompt={() => setPendingAiPrompt(null)}
          />

          <CommandPalette
            open={commandPaletteOpen}
            onClose={() => setCommandPaletteOpen(false)}
            scans={scans}
            darkMode={darkMode}
            onSelectTab={handleSelectTab}
            onSelectScan={(scan) => {
              setSelectedScanId(scan.id);
              setActiveTab('scans');
            }}
            onToggleDarkMode={() => setDarkMode((d) => !d)}
            onResetDemo={handleResetDemo}
          />

          {/* Animated Non-Blocking Action Toast with Live Countdown Bar */}
          <AnimatePresence>
            {toast && (
              <motion.div
                key={toast.id}
                role="status"
                aria-live="polite"
                initial={{ opacity: 0, y: 16, scale: 0.96 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: 10, scale: 0.96 }}
                transition={SPRING_SNAPPY}
                className="fixed bottom-5 right-5 z-50 max-w-sm overflow-hidden rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-950 text-xs font-mono shadow-lg"
              >
                <div className="px-4 py-2.5">{toast.message}</div>
                <motion.div
                  initial={{ scaleX: 1 }}
                  animate={{ scaleX: 0 }}
                  transition={{ duration: 3, ease: 'linear' }}
                  style={{ transformOrigin: 'left center' }}
                  className="h-0.5 w-full bg-slate-400/70 dark:bg-slate-500/70"
                  aria-hidden="true"
                />
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </LayoutGroup>
    </MotionConfig>
  );
}
