import type { CoverageMap } from "@/lib/types";

interface Props {
  coverage: CoverageMap | null | undefined;
  compact?: boolean;
}

export function CoverageBadges({ coverage, compact = false }: Props) {
  if (!coverage) {
    return (
      <span className="inline-flex items-center rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
        Coverage unknown
      </span>
    );
  }

  const ran = coverage.ran?.length ?? 0;
  const partial = coverage.partial?.length ?? 0;
  const notChecked = coverage.not_checked?.length ?? 0;
  const notRun = coverage.not_run?.length ?? 0;
  const err = coverage.error?.length ?? 0;

  return (
    <div className="flex flex-wrap items-center gap-1.5 text-xs">
      <span className="inline-flex items-center rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-sky-300">
        {ran} ran{!compact && coverage.ran?.length ? `: ${coverage.ran.join(", ")}` : ""}
      </span>
      {partial > 0 && (
        <span className="inline-flex items-center rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-amber-300">
          {partial} partial{!compact ? `: ${coverage.partial.join(", ")}` : ""}
        </span>
      )}
      {notChecked > 0 && (
        <span className="inline-flex items-center rounded border border-slate-600 bg-slate-800 px-2 py-0.5 text-slate-300">
          {notChecked} not checked{!compact ? `: ${coverage.not_checked.join(", ")}` : ""}
        </span>
      )}
      {notRun > 0 && (
        <span className="inline-flex items-center rounded border border-slate-600 bg-slate-800 px-2 py-0.5 text-slate-300">
          {notRun} not run{!compact ? `: ${coverage.not_run.join(", ")}` : ""}
        </span>
      )}
      {err > 0 && (
        <span className="inline-flex items-center rounded border border-red-500/40 bg-red-500/10 px-2 py-0.5 text-red-300">
          {err} error{!compact ? `: ${coverage.error.join(", ")}` : ""}
        </span>
      )}
    </div>
  );
}
