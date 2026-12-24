"use client";

import { useEffect, useState } from "react";
import { hasIncompleteCoverage } from "@/lib/api";
import type { CoverageMap } from "@/lib/types";

interface Props {
  score: number | null;
  label: string;
  coverage: CoverageMap | null | undefined;
  dashed?: boolean;
}

export function ScoreRing({ score, label, coverage, dashed = false }: Props) {
  const size = 104;
  const stroke = 7;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;

  // Start at 0 on mount so SVG ring animates smoothly into place (respects prefers-reduced-motion)
  const [renderedScore, setRenderedScore] = useState(0);

  useEffect(() => {
    if (score === null) {
      setRenderedScore(0);
      return;
    }
    const id = requestAnimationFrame(() => setRenderedScore(score));
    return () => cancelAnimationFrame(id);
  }, [score]);

  const pct = score === null ? 0 : Math.max(0, Math.min(100, renderedScore)) / 100;
  const offset = circumference * (1 - pct);
  const incomplete = hasIncompleteCoverage(coverage);

  // Never use green "all clear" styling when coverage is incomplete
  let strokeColor = "#94A3B8";
  let textClass = "text-slate-300";
  if (score !== null) {
    if (score < 60) {
      strokeColor = "#FB7185"; // rose-400
      textClass = "text-rose-400";
    } else if (incomplete) {
      strokeColor = "#FBBF24"; // amber-400
      textClass = "text-amber-300";
    } else if (score < 85) {
      strokeColor = "#FBBF24";
      textClass = "text-amber-300";
    } else {
      strokeColor = "#A3E635"; // electric lime
      textClass = "text-lime-300";
    }
  }

  return (
    <div
      className="relative flex h-[104px] w-[104px] shrink-0 items-center justify-center"
      role="img"
      aria-label={score === null ? `${label}: not scored` : `${label} score ${score} out of 100`}
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="#07090D"
          stroke="#1F2937"
          strokeWidth={stroke}
          strokeDasharray={dashed ? "6 5" : undefined}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className="motion-safe:transition-[stroke-dashoffset] motion-safe:duration-700 motion-safe:ease-out"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={`font-display text-3xl font-bold tabular-nums leading-none ${textClass}`}>
          {score !== null ? score : "—"}
        </span>
        <span className="mt-1 font-mono text-[10px] font-medium uppercase tracking-widest text-slate-400">
          {label}
        </span>
      </div>
    </div>
  );
}
