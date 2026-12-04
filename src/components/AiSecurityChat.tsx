import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Bot,
  Check,
  Copy,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Square,
  X,
} from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { shadowtraceApi } from '../api/client';
import type { AuditVerificationResult, PolicyConfig, ScanRecord } from '../types/shadowtrace';
import { EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';

export interface ChatMessage {
  id: string;
  role: 'user' | 'model';
  text: string;
  error?: boolean;
}

export interface ShieldToggles {
  lockfileIntegrity: boolean;
  installHookGuard: boolean;
  typosquatShield: boolean;
  workflowFirewall: boolean;
}

interface AiSecurityChatProps {
  mode: 'page' | 'drawer';
  open?: boolean;
  onClose?: () => void;
  scans: ScanRecord[];
  selectedScan: ScanRecord | null;
  activeView: string;
  policy: PolicyConfig;
  auditVerification: AuditVerificationResult;
  shields: ShieldToggles;
  messages: ChatMessage[];
  setMessages: React.Dispatch<React.SetStateAction<ChatMessage[]>>;
  pendingPrompt?: string | null;
  onConsumePendingPrompt?: () => void;
  onInspectScan?: (scan: ScanRecord) => void;
}

/** Safe React inline formatter for **bold** and `code` tokens — zero raw HTML injection. */
function renderInlineTokens(text: string): React.ReactNode[] {
  const parts = text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
      return (
        <code
          key={idx}
          className="px-1 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-[11px] font-mono text-slate-900 dark:text-slate-100"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
      return (
        <strong key={idx} className="font-semibold text-slate-950 dark:text-white">
          {part.slice(2, -2)}
        </strong>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

function FormattedAiMessage({ text }: { text: string }) {
  const [copiedBlock, setCopiedBlock] = useState<number | null>(null);
  const segments = text.split(/(```[\s\S]*?```)/g);

  return (
    <div className="space-y-2 text-xs leading-relaxed">
      {segments.map((seg, segIdx) => {
        if (seg.startsWith('```') && seg.endsWith('```')) {
          const inner = seg.slice(3, -3).replace(/^[a-zA-Z0-9_-]+\n/, '').trim();
          return (
            <div
              key={segIdx}
              className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-950 text-slate-100 overflow-hidden"
            >
              <div className="px-3 py-1.5 border-b border-slate-800 flex items-center justify-between text-[10px] font-mono text-slate-400">
                <span>Remediation Command</span>
                <button
                  type="button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(inner);
                    setCopiedBlock(segIdx);
                    window.setTimeout(() => setCopiedBlock(null), 1500);
                  }}
                  className="inline-flex items-center gap-1 hover:text-white transition-colors"
                >
                  {copiedBlock === segIdx ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      Copy
                    </>
                  )}
                </button>
              </div>
              <pre className="p-3 font-mono text-[11px] overflow-x-auto leading-relaxed">
                {inner}
              </pre>
            </div>
          );
        }

        const lines = seg.split('\n').filter((l) => l.trim().length > 0);
        return (
          <div key={segIdx} className="space-y-1.5">
            {lines.map((line, lIdx) => {
              const trimmed = line.trim();
              if (trimmed.startsWith('### ') || trimmed.startsWith('## ')) {
                return (
                  <div
                    key={lIdx}
                    className="font-semibold text-slate-900 dark:text-slate-100 pt-1"
                  >
                    {renderInlineTokens(trimmed.replace(/^#{2,3}\s+/, ''))}
                  </div>
                );
              }
              if (/^[-*]\s+/.test(trimmed)) {
                return (
                  <div key={lIdx} className="flex gap-2 pl-1">
                    <span className="text-slate-400 select-none">•</span>
                    <span className="flex-1">
                      {renderInlineTokens(trimmed.replace(/^[-*]\s+/, ''))}
                    </span>
                  </div>
                );
              }
              return <p key={lIdx}>{renderInlineTokens(trimmed)}</p>;
            })}
          </div>
        );
      })}
    </div>
  );
}

export function AiSecurityChat({
  mode,
  open = true,
  onClose,
  scans,
  selectedScan,
  activeView,
  policy,
  auditVerification,
  shields,
  messages,
  setMessages,
  pendingPrompt,
  onConsumePendingPrompt,
  onInspectScan,
}: AiSecurityChatProps) {
  const [input, setInput] = useState('');
  const [streaming, setStreaming] = useState(false);
  const abortRef = useRef<AbortController | null>(null);
  const bottomRef = useRef<HTMLDivElement | null>(null);

  const blockedScans = useMemo(() => scans.filter((s) => s.decision === 'BLOCK'), [scans]);
  const activeShieldCount = Object.values(shields).filter(Boolean).length;
  const focusedScan = selectedScan ?? blockedScans[0] ?? scans[0] ?? null;

  const quickPrompts = useMemo(() => {
    const prompts: string[] = [];
    if (focusedScan) {
      prompts.push(`Explain why ${focusedScan.projectName} got ${focusedScan.decision} and how to fix it`);
    }
    prompts.push('Give me a quick protection health check of my current workspace');
    prompts.push('Is app ko step-by-step kaise use kare? (Explain in Hinglish)');
    prompts.push('Which blocked package has the highest blast-radius exposure right now?');
    return prompts;
  }, [focusedScan]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [messages, streaming]);

  const sendMessage = async (textOverride?: string) => {
    const promptText = (textOverride ?? input).trim();
    if (!promptText || streaming) return;

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      role: 'user',
      text: promptText,
    };
    const assistantId = `m-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const nextHistory = [...messages, userMsg];

    setMessages([...nextHistory, { id: assistantId, role: 'model', text: '' }]);
    if (!textOverride) setInput('');
    setStreaming(true);

    const controller = new AbortController();
    abortRef.current = controller;

    try {
      await shadowtraceApi.streamAiChat(
        {
          messages: nextHistory
            .filter((m) => !m.error && m.text.trim().length > 0)
            .map((m) => ({ role: m.role, text: m.text })),
          activeView,
          selectedScanId: selectedScan?.id ?? null,
          shields: { ...shields },
        },
        (delta) => {
          setMessages((prev) =>
            prev.map((m) => (m.id === assistantId ? { ...m, text: m.text + delta } : m))
          );
        },
        controller.signal
      );
    } catch (err) {
      if ((err as Error)?.name === 'AbortError') {
        setMessages((prev) =>
          prev.map((m) =>
            m.id === assistantId && !m.text
              ? { ...m, text: 'Response stopped by user.' }
              : m
          )
        );
      } else {
        const msg = err instanceof Error ? err.message : 'Unable to reach AI Advisor.';
        setMessages((prev) =>
          prev.map((m) => (m.id === assistantId ? { ...m, text: msg, error: true } : m))
        );
      }
    } finally {
      abortRef.current = null;
      setStreaming(false);
    }
  };

  useEffect(() => {
    if (pendingPrompt && open && !streaming) {
      const text = pendingPrompt;
      onConsumePendingPrompt?.();
      void sendMessage(text);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingPrompt, open]);

  const stopStreaming = () => {
    abortRef.current?.abort();
  };

  const chatCore = (
    <div className="flex flex-col h-full min-h-0">
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-emerald-600 text-white flex items-center justify-center shrink-0">
            <Bot className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
              ShadowTrace AI Shield Advisor
            </div>
            <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
              {selectedScan
                ? `Context: ${selectedScan.projectName} (${selectedScan.decision})`
                : `Live context: ${scans.length} scans · ${activeShieldCount}/4 shields`}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          {messages.length > 0 && (
            <button
              type="button"
              onClick={() => {
                stopStreaming();
                setMessages([]);
              }}
              title="Reset conversation"
              className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          )}
          {mode === 'drawer' && onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close AI Advisor"
              className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

      {/* Messages Feed */}
      <div className="flex-1 overflow-y-auto p-5 space-y-4">
        {messages.length === 0 ? (
          <div className="space-y-4">
            <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/70 space-y-2">
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Interactive Security Copilot Ready
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Ask anything about blocked pull requests, malicious package evidence, blast-radius exposure, policy thresholds, or how to fix threats — in English, Hindi, or Hinglish.
              </p>
            </div>

            <div className="space-y-2">
              <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Suggested Questions
              </div>
              <div className="grid grid-cols-1 gap-2">
                {quickPrompts.map((q) => (
                  <motion.button
                    key={q}
                    type="button"
                    whileHover={{ x: 2 }}
                    whileTap={{ scale: 0.99 }}
                    transition={SPRING_SNAPPY}
                    onClick={() => void sendMessage(q)}
                    className="text-left px-3.5 py-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-emerald-600 dark:hover:border-emerald-500 text-xs text-slate-700 dark:text-slate-200 transition-colors"
                  >
                    {q}
                  </motion.button>
                ))}
              </div>
            </div>
          </div>
        ) : (
          messages.map((msg) => (
            <motion.div
              key={msg.id}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.18, ease: EASE_OUT_EXPO }}
              className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
            >
              <div
                className={`max-w-[88%] rounded-xl px-4 py-3 ${
                  msg.role === 'user'
                    ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-950 text-xs leading-relaxed'
                    : msg.error
                      ? 'border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 text-red-700 dark:text-red-300 text-xs'
                      : 'border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/70 text-slate-800 dark:text-slate-200'
                }`}
              >
                {msg.role === 'user' ? (
                  <p className="whitespace-pre-wrap">{msg.text}</p>
                ) : msg.text ? (
                  <FormattedAiMessage text={msg.text} />
                ) : (
                  <div className="flex items-center gap-2 text-xs font-mono text-slate-500">
                    <span>Analyzing workspace telemetry...</span>
                  </div>
                )}
              </div>
            </motion.div>
          ))
        )}
        <div ref={bottomRef} />
      </div>

      {/* Input Composer */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void sendMessage();
        }}
        className="p-4 border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shrink-0 space-y-2"
      >
        {messages.length > 0 && (
          <div className="flex items-center gap-1.5 overflow-x-auto pb-1">
            {quickPrompts.slice(0, 2).map((q) => (
              <button
                key={q}
                type="button"
                disabled={streaming}
                onClick={() => void sendMessage(q)}
                className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-800 text-[11px] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:border-slate-400 whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                {q.length > 44 ? `${q.slice(0, 43)}…` : q}
              </button>
            ))}
          </div>
        )}
        <div className="flex items-center gap-2">
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask AI to explain a threat, generate fix commands, or guide you..."
            aria-label="Ask ShadowTrace AI Advisor"
            className="flex-1 px-3.5 py-2.5 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-emerald-600 dark:focus:border-emerald-500"
          />
          {streaming ? (
            <motion.button
              type="button"
              whileTap={{ scale: 0.95 }}
              onClick={stopStreaming}
              aria-label="Stop response"
              className="px-3.5 py-2.5 rounded-lg text-xs font-medium bg-red-600 text-white hover:bg-red-700 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Square className="w-3.5 h-3.5" />
              Stop
            </motion.button>
          ) : (
            <motion.button
              type="submit"
              whileTap={{ scale: 0.96 }}
              disabled={!input.trim()}
              className="px-4 py-2.5 rounded-lg text-xs font-medium bg-emerald-600 text-white hover:bg-emerald-700 disabled:opacity-40 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              <Send className="w-3.5 h-3.5" />
              Send
            </motion.button>
          )}
        </div>
      </form>
    </div>
  );

  if (mode === 'drawer') {
    return (
      <AnimatePresence>
        {open && (
          <div
            className="fixed inset-0 z-50 flex justify-end"
            role="dialog"
            aria-modal="true"
            aria-label="ShadowTrace AI Security Advisor"
          >
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18 }}
              onClick={onClose}
              className="fixed inset-0 bg-slate-950/35 backdrop-blur-[1px]"
              aria-hidden="true"
            />
            <motion.aside
              initial={{ x: '100%' }}
              animate={{ x: 0 }}
              exit={{ x: '100%' }}
              transition={{ duration: 0.24, ease: EASE_OUT_EXPO }}
              className="relative z-10 w-full max-w-md h-full bg-white dark:bg-slate-900 border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col"
            >
              {chatCore}
            </motion.aside>
          </div>
        )}
      </AnimatePresence>
    );
  }

  // Full Workspace Page Mode: Left Live AI Posture Brief + Right Interactive Chat
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          AI Security Advisor & Threat Chat
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Live conversational assistant grounded in your active scans, policy thresholds, blast-radius paths, and SHA-256 audit ledger.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: Live Protection Context Card */}
        <div className="lg:col-span-4 space-y-5">
          <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 space-y-4">
            <div className="flex items-center gap-2.5">
              {auditVerification.valid && blockedScans.length === 0 ? (
                <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
              ) : (
                <ShieldAlert className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0" />
              )}
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Live Shield Telemetry
                </h2>
                <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  Injected automatically into AI context
                </p>
              </div>
            </div>

            <dl className="space-y-2.5 text-xs pt-2 border-t border-slate-100 dark:border-slate-800">
              <div className="flex justify-between">
                <dt className="text-slate-500 dark:text-slate-400">Real-Time Shields</dt>
                <dd className="font-mono font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
                  {activeShieldCount} / 4 Active
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500 dark:text-slate-400">Blocked / Quarantined</dt>
                <dd className="font-mono font-semibold tabular-nums text-red-600 dark:text-red-400">
                  {blockedScans.length} PRs
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500 dark:text-slate-400">Policy Gate Threshold</dt>
                <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  warn {(policy.thresholds.tauWarn * 100).toFixed(0)}% · block {(policy.thresholds.tauBlock * 100).toFixed(0)}%
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-500 dark:text-slate-400">Audit Chain</dt>
                <dd
                  className={`font-mono font-semibold ${
                    auditVerification.valid
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-red-600 dark:text-red-400'
                  }`}
                >
                  {auditVerification.valid ? 'Verified' : 'Tampered'}
                </dd>
              </div>
            </dl>
          </div>

          {focusedScan && (
            <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 space-y-3">
              <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Top Priority Threat in Context
              </div>
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {focusedScan.projectName}
                </span>
                <span className="font-mono text-xs font-semibold text-red-600 dark:text-red-400">
                  {focusedScan.decision} · {(focusedScan.maxPMalicious * 100).toFixed(1)}%
                </span>
              </div>
              <p className="text-xs font-mono text-slate-600 dark:text-slate-400 break-all">
                {focusedScan.packages[0]?.purl ?? '—'}
              </p>
              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  onClick={() =>
                    void sendMessage(
                      `Analyze ${focusedScan.projectName} (${focusedScan.packages[0]?.purl}) and give me exact remediation commands.`
                    )
                  }
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-600 text-white hover:bg-emerald-700 transition-colors"
                >
                  Explain & Fix with AI
                </button>
                {onInspectScan && (
                  <button
                    type="button"
                    onClick={() => onInspectScan(focusedScan)}
                    className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
                  >
                    Open Evidence
                  </button>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Right: Full Interactive AI Chat Panel */}
        <div className="lg:col-span-8 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 overflow-hidden h-[620px] flex flex-col">
          {chatCore}
        </div>
      </div>
    </div>
  );
}
