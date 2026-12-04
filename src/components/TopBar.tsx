import { Bot, Menu, Plus, Search } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';
import { EASE_OUT_EXPO, SPRING_SNAPPY } from './MotionPrimitives';

interface TopBarProps {
  breadcrumbs: Array<{ label: string; onClick?: () => void }>;
  onNewScan: () => void;
  onOpenMobileMenu: () => void;
  onOpenCommandPalette: () => void;
  onToggleAiDrawer: () => void;
  aiDrawerOpen: boolean;
}

export function TopBar({
  breadcrumbs,
  onNewScan,
  onOpenMobileMenu,
  onOpenCommandPalette,
  onToggleAiDrawer,
  aiDrawerOpen,
}: TopBarProps) {
  return (
    <header className="h-14 px-4 sm:px-6 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex items-center justify-between gap-4 sm:gap-8 shrink-0">
      <div className="flex items-center gap-3 min-w-0">
        <motion.button
          type="button"
          whileTap={{ scale: 0.92 }}
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="lg:hidden p-1.5 rounded-md text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
        >
          <Menu className="w-4 h-4" />
        </motion.button>

        <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0">
          <AnimatePresence mode="popLayout" initial={false}>
            {breadcrumbs.map((crumb, idx) => {
              const isLast = idx === breadcrumbs.length - 1;
              return (
                <motion.span
                  key={`${crumb.label}-${idx}`}
                  initial={{ opacity: 0, x: -6 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: 4 }}
                  transition={{ duration: 0.18, ease: EASE_OUT_EXPO }}
                  className="flex items-center gap-2 min-w-0"
                >
                  {idx > 0 && (
                    <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                      /
                    </span>
                  )}
                  {crumb.onClick && !isLast ? (
                    <button
                      type="button"
                      onClick={crumb.onClick}
                      className="text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0"
                    >
                      {crumb.label}
                    </button>
                  ) : (
                    <span
                      className={`truncate ${
                        isLast
                          ? 'font-medium text-slate-900 dark:text-slate-100'
                          : 'text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      {crumb.label}
                    </span>
                  )}
                </motion.span>
              );
            })}
          </AnimatePresence>
        </nav>
      </div>

      <div className="flex items-center gap-2 shrink-0">
        <motion.button
          type="button"
          whileHover={{ y: -1 }}
          whileTap={{ scale: 0.97 }}
          transition={SPRING_SNAPPY}
          onClick={onOpenCommandPalette}
          className="hidden md:inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs text-slate-500 dark:text-slate-400 border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 hover:text-slate-900 dark:hover:text-slate-100 hover:border-slate-300 dark:hover:border-slate-600 transition-colors whitespace-nowrap shrink-0"
        >
          <Search className="w-3.5 h-3.5" />
          <span>Quick Jump</span>
          <kbd className="ml-1 px-1.5 py-0.5 text-[10px] font-mono rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900">
            ⌘K
          </kbd>
        </motion.button>

        <motion.button
          type="button"
          whileHover={{ y: -1 }}
          whileTap={{ scale: 0.97 }}
          transition={SPRING_SNAPPY}
          onClick={onToggleAiDrawer}
          aria-pressed={aiDrawerOpen}
          className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 ${
            aiDrawerOpen
              ? 'border-emerald-600 bg-emerald-600 text-white'
              : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800'
          }`}
        >
          <Bot className="w-3.5 h-3.5" strokeWidth={2} />
          <span>AI Chat</span>
        </motion.button>

        <motion.button
          type="button"
          whileHover="hovered"
          whileTap={{ scale: 0.965 }}
          transition={SPRING_SNAPPY}
          onClick={onNewScan}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-medium bg-emerald-600 text-white hover:bg-emerald-700 transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-600"
        >
          <motion.span
            variants={{ hovered: { rotate: 90 } }}
            transition={SPRING_SNAPPY}
            className="inline-flex"
          >
            <Plus className="w-3.5 h-3.5" strokeWidth={2} />
          </motion.span>
          New Scan
        </motion.button>
      </div>
    </header>
  );
}
