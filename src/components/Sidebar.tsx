import {
  BarChart3,
  Bot,
  FileCheck2,
  Moon,
  Network,
  ScanSearch,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Terminal,
  X,
} from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';

export type WorkspaceTab =
  | 'scans'
  | 'scanner'
  | 'ai-advisor'
  | 'blast-radius'
  | 'evaluation'
  | 'policy'
  | 'integrations'
  | 'audit';

interface SidebarProps {
  activeTab: WorkspaceTab;
  onSelectTab: (tab: WorkspaceTab) => void;
  darkMode: boolean;
  onToggleDarkMode: () => void;
  blockedCount: number;
  auditValid: boolean;
  activeShieldCount: number;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{
  id: WorkspaceTab;
  label: string;
  icon: typeof ScanSearch;
}> = [
  { id: 'scans', label: 'Protection Home', icon: ShieldCheck },
  { id: 'scanner', label: 'Quick & Custom Scan', icon: ScanSearch },
  { id: 'ai-advisor', label: 'AI Security Chat', icon: Bot },
  { id: 'blast-radius', label: 'Blast Radius', icon: Network },
  { id: 'policy', label: 'Shield Policy', icon: SlidersHorizontal },
  { id: 'evaluation', label: 'Evaluation Lab', icon: BarChart3 },
  { id: 'integrations', label: 'CI/CD & Registry', icon: Terminal },
  { id: 'audit', label: 'Audit & Claims', icon: FileCheck2 },
];

export function Sidebar({
  activeTab,
  onSelectTab,
  darkMode,
  onToggleDarkMode,
  blockedCount,
  auditValid,
  activeShieldCount,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const shieldHealthy = auditValid && activeShieldCount === 4;

  const renderNavContent = (idPrefix: string) => (
    <aside className="w-60 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col justify-between min-h-screen h-full">
      <div>
        {/* Quick Heal–style Brand Shield Header */}
        <div className="h-14 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
          <button
            type="button"
            onClick={() => {
              onSelectTab('scans');
              onCloseMobile();
            }}
            className="flex items-center gap-2.5 text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 dark:focus-visible:outline-slate-100 rounded"
          >
            <motion.div
              whileHover={{ rotate: -6, scale: 1.06 }}
              transition={SPRING_SNAPPY}
              className={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 ${
                shieldHealthy
                  ? 'bg-emerald-600 text-white'
                  : !auditValid
                    ? 'bg-red-600 text-white'
                    : 'bg-amber-600 text-white'
              }`}
            >
              <Shield className="w-4 h-4" strokeWidth={2.2} />
            </motion.div>
            <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              ShadowTrace
            </span>
          </button>
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation"
            className="lg:hidden p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Protection Summary Line */}
        <div className="px-5 py-3 border-b border-slate-100 dark:border-slate-800/80 text-xs">
          <div className="flex items-center justify-between">
            <span className="text-slate-500 dark:text-slate-400">Real-Time Shields</span>
            <span
              className={`font-mono font-semibold tabular-nums ${
                activeShieldCount === 4
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {activeShieldCount}/4 On
            </span>
          </div>
        </div>

        <nav aria-label="Primary workspace navigation" className="p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <motion.button
                key={item.id}
                type="button"
                whileTap={{ scale: 0.985 }}
                onClick={() => {
                  onSelectTab(item.id);
                  onCloseMobile();
                }}
                className={`relative w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 dark:focus-visible:outline-slate-100 ${
                  isActive
                    ? 'text-white dark:text-slate-950'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {isActive && (
                  <motion.span
                    layoutId={`${idPrefix}-active-nav`}
                    transition={SPRING_SNAPPY}
                    className="absolute inset-0 rounded-lg bg-slate-900 dark:bg-slate-100"
                    aria-hidden="true"
                  />
                )}
                <span className="relative z-10 flex items-center gap-2.5 whitespace-nowrap">
                  <Icon className="w-4 h-4 shrink-0" strokeWidth={1.8} />
                  {item.label}
                </span>
                {item.id === 'scans' && blockedCount > 0 && (
                  <span
                    className={`relative z-10 font-mono text-xs tabular-nums ${
                      isActive ? 'text-slate-300 dark:text-slate-600' : 'text-red-600 dark:text-red-400'
                    }`}
                  >
                    {blockedCount}
                  </span>
                )}
                {item.id === 'audit' && !auditValid && (
                  <span className="relative z-10 font-mono text-xs font-semibold text-red-600 dark:text-red-400">
                    Alert
                  </span>
                )}
              </motion.button>
            );
          })}
        </nav>
      </div>

      <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
        <motion.button
          type="button"
          whileTap={{ scale: 0.98 }}
          onClick={onToggleDarkMode}
          className="w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
        >
          <span className="flex items-center gap-2 whitespace-nowrap">
            <motion.span
              key={darkMode ? 'sun' : 'moon'}
              initial={{ rotate: -45, opacity: 0 }}
              animate={{ rotate: 0, opacity: 1 }}
              transition={{ duration: 0.2, ease: EASE_OUT_EXPO }}
              className="inline-flex"
            >
              {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            </motion.span>
            {darkMode ? 'Light Theme' : 'Dark Theme'}
          </span>
        </motion.button>

        <div className="px-3 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
          <p className="font-medium text-slate-700 dark:text-slate-300">Zeal COER · Group C8</p>
          <p>Supply-Chain Shield · AY 2026–27</p>
        </div>
      </div>
    </aside>
  );

  return (
    <>
      <div className="hidden lg:block">{renderNavContent('desktop')}</div>
      <AnimatePresence>
        {mobileOpen && (
          <div className="fixed inset-0 z-40 lg:hidden flex">
            <motion.div
              initial={{ x: -240 }}
              animate={{ x: 0 }}
              exit={{ x: -240 }}
              transition={{ duration: 0.24, ease: EASE_OUT_EXPO }}
              className="relative z-50 h-full"
            >
              {renderNavContent('mobile')}
            </motion.div>
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.2 }}
              onClick={onCloseMobile}
              className="flex-1 bg-slate-950/40 backdrop-blur-[1px]"
              aria-hidden="true"
            />
          </div>
        )}
      </AnimatePresence>
    </>
  );
}
