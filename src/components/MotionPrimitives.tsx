import { useEffect, useState } from 'react';
import { animate, motion, useReducedMotion } from 'motion/react';

export const EASE_OUT_EXPO: [number, number, number, number] = [0.16, 1, 0.3, 1];

export const SPRING_SNAPPY = {
  type: 'spring' as const,
  stiffness: 460,
  damping: 34,
  mass: 0.8,
};

export const SPRING_GENTLE = {
  type: 'spring' as const,
  stiffness: 320,
  damping: 30,
  mass: 0.9,
};

export const STAGGER_CONTAINER = {
  hidden: { opacity: 0 },
  visible: {
    opacity: 1,
    transition: {
      staggerChildren: 0.045,
      delayChildren: 0.02,
    },
  },
};

export const STAGGER_ITEM = {
  hidden: { opacity: 0, y: 8 },
  visible: {
    opacity: 1,
    y: 0,
    transition: {
      duration: 0.28,
      ease: EASE_OUT_EXPO,
    },
  },
};

interface AnimatedNumberProps {
  value: number;
  decimals?: number;
  prefix?: string;
  suffix?: string;
  className?: string;
}

export function AnimatedNumber({
  value,
  decimals = 0,
  prefix = '',
  suffix = '',
  className = '',
}: AnimatedNumberProps) {
  const prefersReduced = useReducedMotion();
  const [display, setDisplay] = useState<number>(value);

  useEffect(() => {
    if (prefersReduced) {
      setDisplay(value);
      return;
    }
    const controls = animate(display, value, {
      duration: 0.48,
      ease: EASE_OUT_EXPO,
      onUpdate: (latest) => setDisplay(latest),
    });
    return () => controls.stop();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value, prefersReduced]);

  const formatted = decimals > 0 ? display.toFixed(decimals) : Math.round(display).toString();
  return (
    <span className={`tabular-nums ${className}`}>
      {prefix}
      {formatted}
      {suffix}
    </span>
  );
}

interface AnimatedScaleBarProps {
  pct: number; // 0 to 100
  barClassName: string;
  trackClassName?: string;
  delay?: number;
}

export function AnimatedScaleBar({
  pct,
  barClassName,
  trackClassName = 'h-1.5 w-full bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden',
  delay = 0,
}: AnimatedScaleBarProps) {
  const clamped = Math.min(1, Math.max(0.02, pct / 100));
  return (
    <div className={trackClassName}>
      <motion.div
        initial={{ scaleX: 0 }}
        animate={{ scaleX: clamped }}
        transition={{ duration: 0.55, delay, ease: EASE_OUT_EXPO }}
        style={{ transformOrigin: 'left center' }}
        className={`h-full w-full rounded-full ${barClassName}`}
      />
    </div>
  );
}

interface RiskArcGaugeProps {
  pMalicious: number; // 0..1
  confidenceLow: number;
  confidenceHigh: number;
  band: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

export function RiskArcGauge({
  pMalicious,
  confidenceLow,
  confidenceHigh,
  band,
}: RiskArcGaugeProps) {
  const prefersReduced = useReducedMotion();
  const [animatedP, setAnimatedP] = useState<number>(pMalicious);

  useEffect(() => {
    if (prefersReduced) {
      setAnimatedP(pMalicious);
      return;
    }
    const controls = animate(animatedP, pMalicious, {
      duration: 0.65,
      ease: EASE_OUT_EXPO,
      onUpdate: (v) => setAnimatedP(v),
    });
    return () => controls.stop();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pMalicious, prefersReduced]);

  const strokeColor =
    band === 'CRITICAL'
      ? '#dc2626'
      : band === 'HIGH' || band === 'MEDIUM'
        ? '#d97706'
        : '#16a34a';

  // Semi-circle path from (12, 68) to (128, 68), center (70, 68), radius 58
  const arcPath = 'M 12 68 A 58 58 0 0 1 128 68';
  const clampedP = Math.min(1, Math.max(0, animatedP));
  const theta = Math.PI * (1 - clampedP);
  const tipX = 70 + 58 * Math.cos(theta);
  const tipY = 68 - 58 * Math.sin(theta);

  return (
    <div className="flex flex-col items-center shrink-0">
      <svg width={144} height={84} viewBox="0 0 140 82" aria-label={`Calibrated risk ${(pMalicious * 100).toFixed(1)}%`}>
        {/* Background track */}
        <path
          d={arcPath}
          fill="none"
          stroke="currentColor"
          className="text-slate-200 dark:text-slate-800"
          strokeWidth={8}
          strokeLinecap="round"
        />
        {/* 95% CI shaded range */}
        <motion.path
          d={arcPath}
          fill="none"
          stroke={strokeColor}
          strokeOpacity={0.22}
          strokeWidth={8}
          strokeLinecap="round"
          initial={{ pathLength: 0, pathOffset: 0 }}
          animate={{
            pathOffset: Math.max(0, confidenceLow),
            pathLength: Math.max(0.02, confidenceHigh - confidenceLow),
          }}
          transition={{ duration: 0.7, ease: EASE_OUT_EXPO }}
        />
        {/* Active calibrated probability arc */}
        <motion.path
          d={arcPath}
          fill="none"
          stroke={strokeColor}
          strokeWidth={8}
          strokeLinecap="round"
          initial={{ pathLength: 0 }}
          animate={{ pathLength: Math.min(1, Math.max(0.02, pMalicious)) }}
          transition={{ duration: 0.75, ease: EASE_OUT_EXPO }}
        />
        {/* Live arc-tip indicator riding along calibrated score */}
        <circle
          cx={tipX}
          cy={tipY}
          r={4.2}
          fill={strokeColor}
          stroke="#ffffff"
          strokeWidth={1.8}
        />
        <text
          x={70}
          y={57}
          textAnchor="middle"
          className="fill-slate-900 dark:fill-slate-100 font-mono text-[19px] font-bold tabular-nums"
        >
          {(animatedP * 100).toFixed(1)}%
        </text>
        <text
          x={70}
          y={73}
          textAnchor="middle"
          className="fill-slate-500 dark:fill-slate-400 font-mono text-[10px] font-semibold"
        >
          {band}
        </text>
      </svg>
      <div className="text-[10px] font-mono text-slate-500 dark:text-slate-400 tabular-nums -mt-0.5">
        95% CI [{(confidenceLow * 100).toFixed(0)}%–{(confidenceHigh * 100).toFixed(0)}%]
      </div>
    </div>
  );
}

interface ScanMarker {
  id: string;
  label: string;
  score: number; // 0..1
}

interface AnimatedThresholdSpectrumProps {
  tauWarn: number;
  tauBlock: number;
  markers: ScanMarker[];
}

export function AnimatedThresholdSpectrum({
  tauWarn,
  tauBlock,
  markers,
}: AnimatedThresholdSpectrumProps) {
  const warnPct = Math.max(0, Math.min(100, tauWarn * 100));
  const blockPct = Math.max(warnPct, Math.min(100, tauBlock * 100));

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
        <span>0% ALLOW</span>
        <span>
          WARN {(warnPct).toFixed(0)}% · BLOCK {(blockPct).toFixed(0)}%
        </span>
        <span>100%</span>
      </div>
      <div className="relative h-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-950 overflow-hidden">
        {/* ALLOW band */}
        <motion.div
          animate={{ scaleX: Math.max(0.001, warnPct / 100) }}
          transition={SPRING_GENTLE}
          style={{ transformOrigin: 'left center' }}
          className="absolute inset-y-0 left-0 w-full bg-emerald-500/20 dark:bg-emerald-500/20"
        />
        {/* WARN band */}
        <motion.div
          animate={{
            x: `${warnPct}%`,
            scaleX: Math.max(0.001, (blockPct - warnPct) / 100),
          }}
          transition={SPRING_GENTLE}
          style={{ transformOrigin: 'left center' }}
          className="absolute inset-y-0 left-0 w-full bg-amber-500/25 dark:bg-amber-500/25"
        />
        {/* BLOCK band */}
        <motion.div
          animate={{
            x: `${blockPct}%`,
            scaleX: Math.max(0.001, (100 - blockPct) / 100),
          }}
          transition={SPRING_GENTLE}
          style={{ transformOrigin: 'left center' }}
          className="absolute inset-y-0 left-0 w-full bg-red-500/25 dark:bg-red-500/25"
        />

        {/* Threshold boundary hairlines */}
        <motion.div
          animate={{ left: `${warnPct}%` }}
          transition={SPRING_GENTLE}
          className="absolute inset-y-0 w-0.5 bg-amber-600 dark:bg-amber-400"
          aria-hidden="true"
        />
        <motion.div
          animate={{ left: `${blockPct}%` }}
          transition={SPRING_GENTLE}
          className="absolute inset-y-0 w-0.5 bg-red-600 dark:bg-red-400"
          aria-hidden="true"
        />

        {/* Plotted recorded scan markers */}
        {markers.map((m) => {
          const pct = Math.min(98, Math.max(2, m.score * 100));
          const color =
            m.score >= tauBlock
              ? 'bg-red-600 dark:bg-red-400'
              : m.score >= tauWarn
                ? 'bg-amber-600 dark:bg-amber-400'
                : 'bg-emerald-600 dark:bg-emerald-400';
          return (
            <motion.div
              key={m.id}
              title={`${m.label}: ${(m.score * 100).toFixed(1)}%`}
              initial={{ scale: 0, opacity: 0 }}
              animate={{ scale: 1, opacity: 1, left: `${pct}%` }}
              whileHover={{ scale: 1.45 }}
              transition={SPRING_SNAPPY}
              className={`absolute top-1/2 -translate-y-1/2 -translate-x-1/2 w-2.5 h-2.5 rounded-full border border-white dark:border-slate-900 ${color}`}
            />
          );
        })}
      </div>
    </div>
  );
}
