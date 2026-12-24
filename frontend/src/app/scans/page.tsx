"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, FileArchive, Github, Globe, Loader2, Trash2 } from "lucide-react";
import { CoverageBadges } from "@/components/CoverageBadges";
import { deleteMyHistoryApi, fetchScans, scoreTone } from "@/lib/api";
import type { ScanSummary } from "@/lib/types";

const MODE_ICON = {
  zip: FileArchive,
  github: Github,
  live: Globe,
};

export default function ScansHistoryPage() {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  async function handleDeleteHistory() {
    if (!window.confirm("Delete all scans in your private browser history? This cannot be undone.")) {
      return;
    }
    setDeleting(true);
    try {
      await deleteMyHistoryApi();
      setScans([]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete history.");
    } finally {
      setDeleting(false);
    }
  }

  useEffect(() => {
    fetchScans()
      .then(setScans)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load scans."))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">Scan History</h1>
          <p className="mt-1 text-sm text-slate-400">
            Private to this browser · Scans are automatically deleted after 7 days. Coverage status is always shown next to every score.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {scans.length > 0 && (
            <button
              type="button"
              disabled={deleting}
              onClick={handleDeleteHistory}
              className="inline-flex items-center gap-1.5 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-1.5 text-sm font-medium text-red-300 transition hover:bg-red-500/20 disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Delete my history
            </button>
          )}
          <Link
            href="/"
            className="rounded-md bg-sky-500 px-3 py-1.5 text-sm font-medium text-slate-950 transition hover:bg-sky-400"
          >
            New Scan
          </Link>
        </div>
      </div>

      {loading && (
        <div className="flex items-center gap-2 rounded-xl border border-borderSubtle bg-panel p-6 text-sm text-slate-400">
          <Loader2 className="h-4 w-4 animate-spin" />
          Loading scan history...
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {!loading && !error && scans.length === 0 && (
        <div className="rounded-xl border border-borderSubtle bg-panel p-10 text-center text-sm text-slate-400">
          No scans yet. Upload a ZIP or scan a public GitHub repo to get started.
        </div>
      )}

      {!loading && scans.length > 0 && (
        <div className="space-y-3">
          {scans.map((scan) => {
            const Icon = MODE_ICON[scan.mode] ?? FileArchive;
            const tone = scoreTone(scan.score, scan.coverage);
            const showAdjusted = scan.dismissed_count > 0 && scan.adjusted_score !== null;

            return (
              <Link
                key={scan.id}
                href={`/scans/${scan.id}`}
                className="flex flex-col gap-4 rounded-xl border border-borderSubtle bg-panel p-4 transition hover:border-slate-600 hover:bg-panelElevated sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 space-y-2">
                  <div className="flex items-center gap-2">
                    <Icon className="h-4 w-4 shrink-0 text-slate-400" />
                    <span className="truncate font-mono text-sm font-medium text-slate-100">
                      {scan.target_label}
                    </span>
                    <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[11px] uppercase text-slate-400">
                      {scan.mode}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
                    <span>{new Date(scan.created_at).toLocaleString()}</span>
                    {scan.files_scanned !== null && <span>{scan.files_scanned} files scanned</span>}
                    {scan.dismissed_count > 0 && (
                      <span className="text-amber-300">{scan.dismissed_count} dismissed</span>
                    )}
                  </div>
                  {scan.status === "failed" ? (
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="inline-flex items-center rounded border border-red-500/40 bg-red-500/10 px-2 py-0.5 font-medium text-red-300">
                        Failed
                      </span>
                      <span className="text-slate-400">
                        {scan.error_message || "Scan failed before any checks could run."}
                      </span>
                    </div>
                  ) : (
                    <CoverageBadges coverage={scan.coverage} />
                  )}
                </div>

                <div className="flex shrink-0 items-center gap-4">
                  <div className="text-right">
                    {scan.status === "failed" ? (
                      <div className="inline-flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-1.5">
                        <span className="font-mono text-sm font-semibold text-red-300">Failed</span>
                      </div>
                    ) : (
                      <>
                        <div className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 ${tone.badge}`}>
                          <span className={`font-mono text-lg font-semibold ${tone.text}`}>
                            {scan.score !== null ? scan.score : "—"}
                          </span>
                          <span className="text-[11px] opacity-80">/ 100</span>
                        </div>
                        {showAdjusted && (
                          <div className="mt-1 text-[11px] text-slate-400">
                            Adjusted:{" "}
                            <span className="font-mono font-medium text-slate-200">
                              {scan.adjusted_score}
                            </span>
                          </div>
                        )}
                        <div className="mt-1 text-[11px] text-slate-400">{tone.label}</div>
                      </>
                    )}
                  </div>
                  <ArrowRight className="h-4 w-4 text-slate-500" />
                </div>
              </Link>
            );
          })}
        </div>
      )}
    </div>
  );
}
