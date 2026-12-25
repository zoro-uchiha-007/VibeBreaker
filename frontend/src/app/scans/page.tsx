"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowRight, FileArchive, Github, Globe, Loader2, RefreshCw, Trash2 } from "lucide-react";
import { CoverageBadges } from "@/components/CoverageBadges";
import {
  IS_DEMO_MODE,
  deleteMyHistoryApi,
  fetchScanProgress,
  fetchScans,
  scoreTone,
  startGithubScanAsync,
  submitLiveScan,
} from "@/lib/api";
import type { ScanSummary } from "@/lib/types";

const MODE_ICON = {
  zip: FileArchive,
  github: Github,
  live: Globe,
};

export default function ScansHistoryPage() {
  const router = useRouter();
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [rescanId, setRescanId] = useState<string | null>(null);
  const [rescanPct, setRescanPct] = useState<number | null>(null);

  async function handleRescan(scan: ScanSummary) {
    setError(null);
    setRescanId(scan.id);
    setRescanPct(null);
    try {
      if (scan.mode === "live") {
        const report = await submitLiveScan(scan.target_label);
        router.push(`/scans/${report.id}`);
        return;
      }
      if (scan.mode === "github") {
        const started = await startGithubScanAsync(scan.target_label);
        setRescanPct(0);
        while (true) {
          await new Promise((r) => setTimeout(r, 1200));
          const prog = await fetchScanProgress(started.scan_id);
          setRescanPct(prog.percent);
          if (prog.status === "completed") {
            router.push(`/scans/${started.scan_id}`);
            return;
          }
          if (prog.status === "failed") {
            throw new Error(prog.error_message || "GitHub rescan failed.");
          }
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Rescan failed.");
    } finally {
      setRescanId(null);
      setRescanPct(null);
    }
  }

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
          <h1 className="font-display text-3xl font-bold tracking-tight text-slate-50">
            Scan History
          </h1>
          <p className="mt-1 text-sm text-slate-300">
            Private to this browser · Scans auto-delete after 7 days. Coverage status is shown beside every score.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {!IS_DEMO_MODE && scans.length > 0 && (
            <button
              type="button"
              disabled={deleting}
              onClick={handleDeleteHistory}
              className="inline-flex items-center gap-1.5 rounded-md border border-rose-400/40 bg-rose-500/10 px-3 py-1.5 text-sm font-medium text-rose-200 transition hover:bg-rose-500/20 disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              Delete my history
            </button>
          )}
          <Link
            href="/"
            className="rounded-md bg-lime-400 px-3.5 py-1.5 text-sm font-semibold text-slate-950 transition hover:bg-lime-300"
          >
            {IS_DEMO_MODE ? "Demo Home" : "New Scan"}
          </Link>
        </div>
      </div>

      {loading && (
        <div className="flex items-center gap-2 rounded-xl border border-borderSubtle bg-panel p-6 text-sm text-slate-300">
          <Loader2 className="h-4 w-4 motion-safe:animate-spin" aria-hidden="true" />
          Loading scan history...
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-xl border border-rose-400/40 bg-rose-500/10 p-4 text-sm text-rose-200"
        >
          {error}
        </div>
      )}

      {!loading && !error && scans.length === 0 && (
        <div className="rounded-xl border border-borderSubtle bg-panel p-10 text-center text-sm text-slate-300">
          No scans in this browser session yet. Upload a ZIP/folder or scan a public GitHub repo to start.
        </div>
      )}

      {!loading && scans.length > 0 && (
        <div className="space-y-3">
          {scans.map((scan) => {
            const Icon = MODE_ICON[scan.mode] ?? FileArchive;
            const tone = scoreTone(scan.score, scan.coverage);
            const showAdjusted = scan.dismissed_count > 0 && scan.adjusted_score !== null;

            return (
              <div
                key={scan.id}
                className="flex flex-col gap-4 rounded-xl border border-borderSubtle bg-panel p-4 transition hover:border-lime-400/40 hover:bg-panelElevated sm:flex-row sm:items-center sm:justify-between"
              >
                <Link href={`/scans/${scan.id}`} className="min-w-0 flex-1 space-y-2">
                  <div className="flex items-center gap-2">
                    <Icon className="h-4 w-4 shrink-0 text-lime-400" aria-hidden="true" />
                    <span className="truncate font-mono text-sm font-medium text-slate-50">
                      {scan.target_label}
                    </span>
                    <span className="rounded border border-slate-700 bg-[#07090D] px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                      {scan.mode}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
                    <span className="tabular-nums">{new Date(scan.created_at).toLocaleString()}</span>
                    {scan.files_scanned !== null && (
                      <span className="tabular-nums">{scan.files_scanned} files scanned</span>
                    )}
                    {scan.dismissed_count > 0 && (
                      <span className="text-amber-200">{scan.dismissed_count} dismissed</span>
                    )}
                  </div>
                  {scan.status === "failed" ? (
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="inline-flex items-center rounded border border-rose-400/45 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-200">
                        Failed
                      </span>
                      <span className="text-slate-300">
                        {scan.error_message || "Scan failed before any checks could run."}
                      </span>
                    </div>
                  ) : (
                    <CoverageBadges coverage={scan.coverage} />
                  )}
                </Link>

                <div className="flex shrink-0 items-center gap-3">
                  {!IS_DEMO_MODE &&
                    (scan.mode === "github" || scan.mode === "live" ? (
                      <button
                        type="button"
                        disabled={rescanId !== null}
                        onClick={() => handleRescan(scan)}
                        className="inline-flex items-center gap-1.5 rounded-md border border-lime-400/45 bg-lime-400/10 px-2.5 py-1.5 text-xs font-medium text-lime-200 transition hover:bg-lime-400/20 disabled:opacity-50"
                      >
                        {rescanId === scan.id ? (
                          <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" aria-hidden="true" />
                        ) : (
                          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                        {rescanId === scan.id
                          ? rescanPct !== null
                            ? `${rescanPct}%`
                            : "Scanning..."
                          : "Rescan"}
                      </button>
                    ) : (
                      <Link
                        href="/"
                        title="Uploaded files are deleted immediately after scanning; re-upload to scan again."
                        className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#0A0E14] px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:border-lime-400/40 hover:text-lime-200"
                      >
                        Re-upload
                      </Link>
                    ))}

                  <Link href={`/scans/${scan.id}`} className="flex items-center gap-3">
                    <div className="text-right">
                      {scan.status === "failed" ? (
                        <div className="inline-flex items-center gap-2 rounded-lg border border-rose-400/45 bg-rose-500/15 px-3 py-1.5">
                          <span className="font-mono text-sm font-semibold text-rose-200">
                            Failed
                          </span>
                        </div>
                      ) : (
                        <>
                          <div className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 ${tone.badge}`}>
                            <span className={`font-display text-lg font-bold tabular-nums ${tone.text}`}>
                              {scan.score !== null ? scan.score : "—"}
                            </span>
                            <span className="font-mono text-[11px] opacity-85">/ 100</span>
                          </div>
                          {showAdjusted && (
                            <div className="mt-1 text-[11px] text-slate-300">
                              Adjusted:{" "}
                              <span className="font-mono font-semibold text-slate-100 tabular-nums">
                                {scan.adjusted_score}
                              </span>
                            </div>
                          )}
                          <div className="mt-1 text-[11px] text-slate-400">{tone.label}</div>
                        </>
                      )}
                    </div>
                    <ArrowRight className="h-4 w-4 text-slate-400" aria-hidden="true" />
                  </Link>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
