import { useEffect, useMemo, useRef, useState } from 'react';
import {
  BarChart3,
  Bot,
  FileCheck2,
  GitBranch,
  Moon,
  Network,
  Package,
  RotateCcw,
  ScanSearch,
  Search,
  SlidersHorizontal,
  Sun,
  Terminal,
} from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import type { ScanRecord } from '../types/shadowtrace';
import { EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';
import type { WorkspaceTab } from './Sidebar';

interface CommandItem {
  id: string;
  group: 'Workspace' | 'Recorded Scans' | 'Actions';
  label: string;
  meta: string;
  icon: typeof Search;
  action: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  scans: ScanRecord[];
  darkMode: boolean;
  onSelectTab: (tab: WorkspaceTab) => void;
  onSelectScan: (scan: ScanRecord) => void;
  onToggleDarkMode: () => void;
  onResetDemo: () => Promise<void>;
}

export function CommandPalette({
  open,
  onClose,
  scans,
  darkMode,
  onSelectTab,
  onSelectScan,
  onToggleDarkMode,
  onResetDemo,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIndex(0);
      window.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const allItems = useMemo<CommandItem[]>(() => {
    const navItems: CommandItem[] = [
      {
        id: 'nav-scans',
        group: 'Workspace',
        label: 'Protection Home',
        meta: 'Shield status, Quick Scan & ledger',
        icon: GitBranch,
        action: () => onSelectTab('scans'),
      },
      {
        id: 'nav-scanner',
        group: 'Workspace',
        label: 'Quick & Custom Scan',
        meta: 'Analyze lockfile, source, or workflow',
        icon: ScanSearch,
        action: () => onSelectTab('scanner'),
      },
      {
        id: 'nav-ai',
        group: 'Workspace',
        label: 'AI Security Chat',
        meta: 'Ask AI to explain threats & fix commands',
        icon: Bot,
        action: () => onSelectTab('ai-advisor'),
      },
      {
        id: 'nav-blast',
        group: 'Workspace',
        label: 'Blast Radius Graph',
        meta: 'Interactive exposure DAG',
        icon: Network,
        action: () => onSelectTab('blast-radius'),
      },
      {
        id: 'nav-eval',
        group: 'Workspace',
        label: 'Evaluation Lab',
        meta: 'Ablation, robustness & benchmarks',
        icon: BarChart3,
        action: () => onSelectTab('evaluation'),
      },
      {
        id: 'nav-policy',
        group: 'Workspace',
        label: 'Policy & Rule Catalog',
        meta: 'Thresholds, allowlist & 16 rule tests',
        icon: SlidersHorizontal,
        action: () => onSelectTab('policy'),
      },
      {
        id: 'nav-integrations',
        group: 'Workspace',
        label: 'CI/CD & Package Registry',
        meta: 'PURL lookup, GitHub Action & CLI gate',
        icon: Terminal,
        action: () => onSelectTab('integrations'),
      },
      {
        id: 'nav-audit',
        group: 'Workspace',
        label: 'Audit & Claims Matrix',
        meta: 'SHA-256 chain & tamper verification',
        icon: FileCheck2,
        action: () => onSelectTab('audit'),
      },
    ];

    const scanItems: CommandItem[] = scans.slice(0, 12).map((scan) => ({
      id: `scan-${scan.id}`,
      group: 'Recorded Scans',
      label: `${scan.projectName}${scan.prNumber ? ` #${scan.prNumber}` : ''}`,
      meta: `${scan.decision} · ${(scan.maxPMalicious * 100).toFixed(0)}% · ${scan.packages[0]?.purl ?? scan.ecosystem}`,
      icon: Package,
      action: () => onSelectScan(scan),
    }));

    const quickActions: CommandItem[] = [
      {
        id: 'act-theme',
        group: 'Actions',
        label: darkMode ? 'Switch to Light Theme' : 'Switch to Dark Theme',
        meta: 'Persisted UI preference',
        icon: darkMode ? Sun : Moon,
        action: onToggleDarkMode,
      },
      {
        id: 'act-reset',
        group: 'Actions',
        label: 'Reset Demo Workspace to Baseline',
        meta: 'Restores 5 inert seed scans & clean SHA-256 ledger',
        icon: RotateCcw,
        action: () => {
          void onResetDemo();
        },
      },
    ];

    return [...navItems, ...scanItems, ...quickActions];
  }, [scans, darkMode, onSelectTab, onSelectScan, onToggleDarkMode, onResetDemo]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allItems;
    return allItems.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        item.meta.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q)
    );
  }, [allItems, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIndex((i) => (filtered.length > 0 ? (i + 1) % filtered.length : 0));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIndex((i) => (filtered.length > 0 ? (i - 1 + filtered.length) % filtered.length : 0));
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const chosen = filtered[activeIndex];
        if (chosen) {
          chosen.action();
          onClose();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, filtered, activeIndex, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] px-4"
          role="dialog"
          aria-modal="true"
          aria-label="ShadowTrace command palette"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.16 }}
            onClick={onClose}
            className="fixed inset-0 bg-slate-950/40 backdrop-blur-[1px]"
            aria-hidden="true"
          />

          <motion.div
            initial={{ opacity: 0, y: -10, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -8, scale: 0.98 }}
            transition={{ duration: 0.18, ease: EASE_OUT_EXPO }}
            className="relative z-10 w-full max-w-xl rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-xl overflow-hidden"
          >
            <div className="flex items-center gap-3 px-4 py-3 border-b border-slate-200 dark:border-slate-800">
              <Search className="w-4 h-4 text-slate-400 shrink-0" />
              <input
                ref={inputRef}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Jump to workspace view, scan, package purl, or action..."
                className="flex-1 bg-transparent text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none"
              />
              <kbd className="px-1.5 py-0.5 text-[10px] font-mono rounded border border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400">
                ESC
              </kbd>
            </div>

            <div className="max-h-80 overflow-y-auto p-2 space-y-0.5">
              {filtered.length === 0 ? (
                <div className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
                  No matching commands or scans.
                </div>
              ) : (
                filtered.map((item, idx) => {
                  const Icon = item.icon;
                  const isActive = idx === activeIndex;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onMouseEnter={() => setActiveIndex(idx)}
                      onClick={() => {
                        item.action();
                        onClose();
                      }}
                      className={`relative w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg text-left transition-colors ${
                        isActive
                          ? 'text-white dark:text-slate-950'
                          : 'text-slate-700 dark:text-slate-300'
                      }`}
                    >
                      {isActive && (
                        <motion.span
                          layoutId="cmd-palette-active"
                          transition={SPRING_SNAPPY}
                          className="absolute inset-0 rounded-lg bg-slate-900 dark:bg-slate-100"
                          aria-hidden="true"
                        />
                      )}
                      <span className="relative z-10 flex items-center gap-2.5 min-w-0">
                        <Icon className="w-4 h-4 shrink-0" />
                        <span className="text-xs font-medium truncate">{item.label}</span>
                      </span>
                      <span
                        className={`relative z-10 text-[11px] font-mono truncate max-w-[240px] ${
                          isActive
                            ? 'text-slate-300 dark:text-slate-600'
                            : 'text-slate-400 dark:text-slate-500'
                        }`}
                      >
                        {item.meta}
                      </span>
                    </button>
                  );
                })
              )}
            </div>

            <div className="px-4 py-2 border-t border-slate-100 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-slate-400">
              <span>↑↓ navigate · ↵ select</span>
              <span>ShadowTrace Quick Jump</span>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
