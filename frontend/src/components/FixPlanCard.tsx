"use client";

import { useState } from "react";
import { Wrench, Copy, Check, ArrowDownRight } from "lucide-react";
import { buildFullFixPrompt, type FixPlanItem } from "@/lib/export";
import type { ScanDetail } from "@/lib/types";

const SEVERITY_BADGE: Record<string, string> = {
  critical: "border-rose-400/50 bg-rose-500/15 text-rose-200",
  high: "border-orange-400/50 bg-orange-500/15 text-orange-200",
  medium: "border-amber-400/45 bg-amber-500/15 text-amber-200",
  low: "border-sky-400/45 bg-sky-500/15 text-sky-200",
  info: "border-slate-600 bg-slate-800 text-slate-200",
};

interface Props {
  scan: ScanDetail;
  plan: FixPlanItem[];
  onFilterCheck: (checkId: string) => void;
}

export function FixPlanCard({ scan, plan, onFilterCheck }: Props) {
  const [copied, setCopied] = useState(false);

  if (plan.length === 0) return null;

  const topItems = plan.slice(0, 5);

  async function handleCopyAll() {
    await navigator.clipboard.writeText(buildFullFixPrompt(scan, plan));
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <section
      aria-label="Priority Fix Plan"
      className="rounded-xl border border-lime-400/30 bg-panel p-5 sm:p-6"
    >
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 font-display text-base font-semibold text-slate-50">
            <Wrench className="h-4 w-4 text-lime-400" aria-hidden="true" />
            Priority Fix Plan (Start Here)
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Top {topItems.length} of {plan.length} active issue type(s), ranked by severity and count.
          </p>
        </div>

        <button
          type="button"
          onClick={handleCopyAll}
          className="inline-flex items-center gap-1.5 rounded-md border border-lime-400/50 bg-lime-400/10 px-3 py-1.5 text-xs font-medium text-lime-200 transition hover:bg-lime-400/20"
        >
          {copied ? (
            <Check className="h-3.5 w-3.5 text-lime-300" aria-hidden="true" />
          ) : (
            <Copy className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          {copied ? "Copied full fix prompt" : "Copy full fix plan prompt"}
        </button>
      </div>

      <ol className="space-y-2.5">
        {topItems.map((item, idx) => {
          const oneLineFix = item.suggestedFix.replace(/\s+/g, " ").trim();
          return (
            <li
              key={item.key}
              className="rounded-lg border border-slate-800 bg-[#0A0E14] p-3.5 text-xs"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold text-lime-300">#{idx + 1}</span>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                        SEVERITY_BADGE[item.severity] || SEVERITY_BADGE.info
                      }`}
                    >
                      {item.severity}
                    </span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-200 tabular-nums">
                      {item.count}×
                    </span>
                    <span className="font-medium text-slate-100">{item.title}</span>
                  </div>
                  <p className="leading-relaxed text-slate-300">
                    <span className="font-semibold text-lime-300">Suggested fix: </span>
                    {oneLineFix}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => onFilterCheck(item.checkId)}
                  className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-panel px-2.5 py-1 font-mono text-[11px] text-slate-200 transition hover:border-lime-400/50 hover:text-lime-200"
                >
                  Filter {item.checkId}
                  <ArrowDownRight className="h-3 w-3" aria-hidden="true" />
                </button>
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
