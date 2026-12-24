import type { CoverageMap } from "@/lib/types";

interface Props {
  coverage: CoverageMap | null | undefined;
  compact?: boolean;
}

export function CoverageBadges({ coverage, compact = false }: Props) {
  if (!coverage) {
    return (
      <span className="inline-flex items-center rounded border border-slate-600 bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-200">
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
    <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
      <span className="inline-flex items-center rounded border border-lime-400/30 bg-lime-400/10 px-2 py-0.5 text-lime-200">
        {ran} ran{!compact && coverage.ran?.length ? `: ${coverage.ran.join(", ")}` : ""}
      </span>
      {partial > 0 && (
        <span className="inline-flex items-center rounded border border-amber-400/40 bg-amber-400/10 px-2 py-0.5 text-amber-200">
          {partial} partial{!compact && coverage.partial?.length ? `: ${coverage.partial.join(", ")}` : ""}
        </span>
      )}
      {notChecked > 0 && (
        <span className="inline-flex items-center rounded border border-slate-600 bg-slate-800/90 px-2 py-0.5 text-slate-200">
          {notChecked} not checked{!compact && coverage.not_checked?.length ? `: ${coverage.not_checked.join(", ")}` : ""}
        </span>
      )}
      {notRun > 0 && (
        <span className="inline-flex items-center rounded border border-slate-600 bg-slate-800/90 px-2 py-0.5 text-slate-200">
          {notRun} not run{!compact && coverage.not_run?.length ? `: ${coverage.not_run.join(", ")}` : ""}
        </span>
      )}
      {err > 0 && (
        <span className="inline-flex items-center rounded border border-rose-400/40 bg-rose-400/10 px-2 py-0.5 text-rose-200">
          {err} error{!compact && coverage.error?.length ? `: ${coverage.error.join(", ")}` : ""}
        </span>
      )}
    </div>
  );
}
