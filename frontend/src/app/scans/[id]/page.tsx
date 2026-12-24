"use client";

import { useEffect, useMemo, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import {
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  Search,
  Loader2,
  AlertTriangle,
  Info,
  Download,
  RefreshCw,
} from "lucide-react";
import { CoverageBadges } from "@/components/CoverageBadges";
import { FindingGroupCard, type FindingGroup } from "@/components/FindingGroupCard";
import { FixPlanCard } from "@/components/FixPlanCard";
import { ScoreRing } from "@/components/ScoreRing";
import { buildFixPlan, buildMarkdownReport, downloadTextFile } from "@/lib/export";
import {
  compareScansApi,
  dismissFindingApi,
  dismissFindingsBulkApi,
  fetchScanDetail,
  fetchScans,
  restoreFindingApi,
  scoreTone,
} from "@/lib/api";
import type { Finding, ScanDetail, ScanDiff, ScanSummary } from "@/lib/types";

type StatusFilter = "active" | "dismissed" | "all";
type VerificationFilter = "all" | "unverified" | "verified";

function fileFromLocation(loc: string): string {
  const m = loc.match(/^(.*):\d+$/);
  return m ? m[1] : loc;
}

function ruleIdFromFinding(f: Finding): string {
  if (typeof f.metadata?.rule_id === "string") return f.metadata.rule_id;
  return f.check_id;
}

export default function ScanReportPage() {
  const params = useParams<{ id: string }>();
  const scanId = params?.id ?? "";

  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showScoring, setShowScoring] = useState(false);
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("active");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [confidenceFilter, setConfidenceFilter] = useState("all");
  const [verificationFilter, setVerificationFilter] = useState<VerificationFilter>("all");
  const [checkFilter, setCheckFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [forceExpandGroups, setForceExpandGroups] = useState<boolean | null>(null);
  const [otherScans, setOtherScans] = useState<ScanSummary[]>([]);
  const [compareId, setCompareId] = useState("");
  const [diff, setDiff] = useState<ScanDiff | null>(null);

  useEffect(() => {
    if (!scanId) return;
    setLoading(true);
    fetchScanDetail(scanId)
      .then(setScan)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load scan report."))
      .finally(() => setLoading(false));
    fetchScans()
      .then((rows) => setOtherScans(rows.filter((r) => r.id !== scanId && r.status === "completed")))
      .catch(() => setOtherScans([]));
  }, [scanId]);

  useEffect(() => {
    if (!compareId || !scanId) {
      setDiff(null);
      return;
    }
    compareScansApi(scanId, compareId)
      .then(setDiff)
      .catch(() => setDiff(null));
  }, [compareId, scanId]);

  async function handleDismiss(findingId: string, reason: string) {
    if (!scan) return;
    const updated = await dismissFindingApi(scan.id, findingId, reason);
    setScan(updated);
  }

  async function handleDismissBulk(findingIds: string[], reason: string) {
    if (!scan) return;
    const updated = await dismissFindingsBulkApi(scan.id, findingIds, reason);
    setScan(updated);
  }

  async function handleRestore(findingId: string) {
    if (!scan) return;
    const updated = await restoreFindingApi(scan.id, findingId);
    setScan(updated);
  }

  const allChecks = useMemo(() => {
    if (!scan) return [];
    const set = new Set<string>();
    (scan.checks_ran ?? []).forEach((c) => set.add(c.check_id));
    (scan.checks_skipped ?? []).forEach((c) => set.add(c.check_id));
    scan.findings.forEach((f) => set.add(f.check_id));
    return Array.from(set).sort();
  }, [scan]);

  const counts = useMemo(() => {
    if (!scan) return { active: 0, dismissed: 0, unverified: 0 };
    return {
      active: scan.findings.filter((f) => !f.dismissed).length,
      dismissed: scan.findings.filter((f) => f.dismissed).length,
      unverified: scan.findings.filter((f) => Boolean(f.metadata?.unverified)).length,
    };
  }, [scan]);

  const filteredFindings = useMemo(() => {
    if (!scan) return [];
    const q = search.trim().toLowerCase();
    return scan.findings.filter((f) => {
      if (statusFilter === "active" && f.dismissed) return false;
      if (statusFilter === "dismissed" && !f.dismissed) return false;
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (confidenceFilter !== "all" && f.confidence !== confidenceFilter) return false;
      const isUnv = Boolean(f.metadata?.unverified);
      if (verificationFilter === "unverified" && !isUnv) return false;
      if (verificationFilter === "verified" && isUnv) return false;
      if (checkFilter !== "all" && f.check_id !== checkFilter) return false;
      if (q) {
        const hay = `${f.title} ${f.location} ${f.explanation} ${f.tool_used} ${f.code_snippet ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [scan, statusFilter, severityFilter, confidenceFilter, verificationFilter, checkFilter, search]);

  const fixPlan = useMemo(() => (scan ? buildFixPlan(scan.findings) : []), [scan]);

  const groups: FindingGroup[] = useMemo(() => {
    const map = new Map<string, FindingGroup>();
    for (const f of filteredFindings) {
      const ruleId = ruleIdFromFinding(f);
      const file = fileFromLocation(f.location);
      const key = `${ruleId}::${file}`;
      const existing = map.get(key);
      if (existing) {
        existing.items.push(f);
      } else {
        map.set(key, {
          key,
          ruleId,
          file,
          checkId: f.check_id,
          severity: f.severity,
          title: f.title,
          items: [f],
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => b.items.length - a.items.length);
  }, [filteredFindings]);

  if (loading) {
    return (
      <div className="flex items-center gap-2 rounded-xl border border-borderSubtle bg-panel p-8 text-sm text-slate-300">
        <Loader2 className="h-4 w-4 motion-safe:animate-spin" aria-hidden="true" />
        Loading scan report...
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="space-y-4">
        <Link
          href="/scans"
          className="inline-flex items-center gap-1.5 text-sm text-slate-300 hover:text-lime-300"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Back to History
        </Link>
        <div
          role="alert"
          className="rounded-xl border border-rose-400/40 bg-rose-500/10 p-6 text-sm text-rose-200"
        >
          {error || "Report not found."}
        </div>
      </div>
    );
  }

  const origTone = scoreTone(scan.score, scan.coverage);
  const hasDismissed = scan.dismissed_count > 0;
  const bd = scan.score_breakdown;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link
          href="/scans"
          className="inline-flex items-center gap-1.5 text-sm text-slate-300 hover:text-lime-300"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Back to History
        </Link>
        <span className="font-mono text-xs text-slate-400">
          DB: {scan.database_engine ?? "unknown"} · Private session · Auto-deleted in 7 days
        </span>
      </div>

      {/* Top Score + Coverage Summary */}
      <section className="rounded-xl border border-borderSubtle bg-panel p-5 sm:p-6">
        <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
          <div className="flex flex-wrap items-center gap-5">
            <ScoreRing
              score={scan.score}
              label={hasDismissed ? "Original" : "Score"}
              coverage={scan.coverage}
            />

            {hasDismissed && (
              <ScoreRing
                score={scan.adjusted_score}
                label="Adjusted"
                coverage={scan.coverage}
                dashed
              />
            )}

            <div className="min-w-0 space-y-2">
              <h1 className="truncate font-mono text-lg font-semibold text-slate-50">
                {scan.target_label}
              </h1>
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-300">
                <span className="rounded border border-slate-700 bg-[#07090D] px-1.5 py-0.5 font-mono uppercase">
                  {scan.mode}
                </span>
                {scan.files_scanned !== null && (
                  <span className="tabular-nums">{scan.files_scanned} files scanned</span>
                )}
                <span className="tabular-nums">{scan.findings.length} total findings</span>
                {counts.unverified > 0 && (
                  <span className="inline-flex items-center gap-1 rounded border border-amber-400/40 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[11px] text-amber-200">
                    <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                    {counts.unverified} unverified
                  </span>
                )}
              </div>
              {scan.status === "failed" ? (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="inline-flex items-center rounded border border-rose-400/45 bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-200">
                    Failed
                  </span>
                  <span className="text-slate-200">
                    {scan.error_message || "Scan failed before any checks could run."}
                  </span>
                </div>
              ) : (
                <>
                  <CoverageBadges coverage={scan.coverage} />
                  <p className="text-xs text-slate-300">
                    {scan.score_label ?? origTone.label}
                  </p>
                </>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 self-start md:self-center">
            <button
              type="button"
              onClick={() =>
                downloadTextFile(
                  `vibebreaker-${scan.id.slice(0, 8)}.md`,
                  buildMarkdownReport(scan, fixPlan),
                  "text/markdown"
                )
              }
              className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-slate-700 bg-[#0A0E14] px-3 py-2 text-xs font-medium text-slate-100 transition hover:border-lime-400/50 hover:text-lime-200"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export .md
            </button>
            <button
              type="button"
              onClick={() =>
                downloadTextFile(
                  `vibebreaker-${scan.id.slice(0, 8)}.json`,
                  JSON.stringify(scan, null, 2),
                  "application/json"
                )
              }
              className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-slate-700 bg-[#0A0E14] px-3 py-2 text-xs font-medium text-slate-100 transition hover:border-lime-400/50 hover:text-lime-200"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export .json
            </button>
            <button
              type="button"
              aria-expanded={showScoring}
              onClick={() => setShowScoring((v) => !v)}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-slate-700 bg-[#0A0E14] px-3 py-2 text-xs font-medium text-slate-100 transition hover:border-lime-400/50 hover:text-lime-200"
            >
              {showScoring ? (
                <ChevronDown className="h-3.5 w-3.5 text-lime-400" aria-hidden="true" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              )}
              How score was calculated
            </button>
          </div>
        </div>

        <div className="mt-5 flex items-start gap-2 rounded-lg border border-slate-700/80 bg-[#0A0E14] px-3.5 py-2.5 text-xs text-slate-300">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-lime-400" aria-hidden="true" />
          <span>
            {bd?.disclaimer ??
              "No app should ever be considered 100% secure based on automated checks alone. Review which checks ran, were partial, or were not checked."}
          </span>
        </div>

        {showScoring && bd && (
          <div className="mt-4 space-y-3 rounded-lg border border-borderSubtle bg-[#07090D] p-4 text-xs">
            <div className="flex flex-wrap gap-6 text-slate-200">
              <span>
                Base score: <strong className="tabular-nums">{bd.base_score ?? 100}</strong>
              </span>
              <span>
                Total capped deduction:{" "}
                <strong className="tabular-nums">-{bd.total_applied_deduction ?? 0}</strong>
              </span>
              <span>
                Critical ceiling (59):{" "}
                <strong>{bd.critical_cap_applied ? "Applied" : "Not applied"}</strong>
              </span>
            </div>
            {(bd.categories?.length ?? 0) > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-1.5 pr-4">Category</th>
                      <th className="py-1.5 pr-4">Findings</th>
                      <th className="py-1.5 pr-4">Raw deduction</th>
                      <th className="py-1.5 pr-4">Cap</th>
                      <th className="py-1.5">Applied</th>
                    </tr>
                  </thead>
                  <tbody>
                    {bd.categories?.map((cat) => (
                      <tr key={cat.category} className="border-b border-slate-900 text-slate-100">
                        <td className="py-1.5 pr-4">{cat.category}</td>
                        <td className="py-1.5 pr-4 tabular-nums">{cat.finding_count}</td>
                        <td className="py-1.5 pr-4 tabular-nums">-{cat.raw_deduction}</td>
                        <td className="py-1.5 pr-4 tabular-nums">{cat.cap}</td>
                        <td className="py-1.5 tabular-nums">
                          -{cat.applied_deduction}
                          {cat.was_capped && (
                            <span className="ml-1.5 text-amber-300">(capped)</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Priority Fix Plan (immediately visible suggested solutions) */}
      {scan.status !== "failed" && fixPlan.length > 0 && (
        <FixPlanCard
          scan={scan}
          plan={fixPlan}
          onFilterCheck={(chk) => {
            setStatusFilter("active");
            setCheckFilter(chk);
            document.getElementById("findings-section")?.scrollIntoView({ behavior: "smooth" });
          }}
        />
      )}

      {/* Re-scan / Compare Diff */}
      {scan.status !== "failed" && otherScans.length > 0 && (
        <section className="space-y-3 rounded-xl border border-borderSubtle bg-panel p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-display text-sm font-semibold text-slate-100">
              Compare with a Previous Scan
            </h2>
            <select
              aria-label="Compare scan selector"
              value={compareId}
              onChange={(e) => setCompareId(e.target.value)}
              className="max-w-md rounded-md border border-slate-700 bg-[#0A0E14] px-2.5 py-1.5 font-mono text-xs text-slate-100"
            >
              <option value="">Select previous scan...</option>
              {otherScans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.target_label} · {s.score ?? "—"}/100 · {new Date(s.created_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                </option>
              ))}
            </select>
          </div>

          {diff && (
            <div className="space-y-3">
              <div className="grid gap-3 text-xs sm:grid-cols-4">
                <div className="rounded-lg border border-slate-800 bg-[#0A0E14] p-3">
                  <div className="text-slate-400">Score delta</div>
                  <div className="mt-1 font-display text-xl font-bold tabular-nums text-slate-100">
                    {diff.score_delta === null
                      ? "—"
                      : diff.score_delta > 0
                      ? `+${diff.score_delta}`
                      : `${diff.score_delta}`}
                  </div>
                </div>
                <div className="rounded-lg border border-lime-400/35 bg-lime-400/10 p-3">
                  <div className="text-lime-200">Fixed</div>
                  <div className="mt-1 font-display text-xl font-bold tabular-nums text-lime-300">
                    {diff.fixed_count}
                  </div>
                </div>
                <div className="rounded-lg border border-rose-400/35 bg-rose-500/10 p-3">
                  <div className="text-rose-200">New</div>
                  <div className="mt-1 font-display text-xl font-bold tabular-nums text-rose-300">
                    {diff.new_count}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-700 bg-[#0A0E14] p-3">
                  <div className="text-slate-300">Remaining</div>
                  <div className="mt-1 font-display text-xl font-bold tabular-nums text-slate-100">
                    {diff.remaining_count}
                  </div>
                </div>
              </div>

              <p className="text-xs text-slate-300">
                Previous scan had{" "}
                <strong className="tabular-nums text-slate-100">
                  {diff.fixed_count + diff.remaining_count}
                </strong>{" "}
                issue(s): <strong className="text-lime-300">{diff.fixed_count} fixed</strong>,{" "}
                <strong className="text-rose-300">{diff.new_count} new</strong>, and{" "}
                <strong className="text-slate-100">{diff.remaining_count} still open</strong>.
                {diff.score_delta === 0 && diff.fixed_count > 0 && diff.remaining_count > 0 && (
                  <span className="text-amber-200">
                    {" "}Score didn&apos;t move yet because a remaining Critical issue caps the score at 59.
                  </span>
                )}
              </p>

              <details className="group rounded-lg border border-slate-800 bg-[#0A0E14] text-xs">
                <summary className="flex cursor-pointer list-none items-center justify-between px-3 py-2 text-slate-300 hover:text-lime-300">
                  <span>Show exact items (Fixed / New / Remaining)</span>
                  <ChevronDown className="h-3.5 w-3.5 transition group-open:rotate-180" aria-hidden="true" />
                </summary>
                <div className="space-y-3 border-t border-slate-800 px-3 py-2.5">
                  {diff.fixed.length > 0 && (
                    <div>
                      <div className="mb-1 font-mono text-[11px] font-semibold uppercase text-lime-300">
                        Fixed ({diff.fixed.length})
                      </div>
                      <ul className="space-y-1 text-slate-200">
                        {diff.fixed.map((f) => (
                          <li key={f.id} className="truncate">
                            ✓ {f.title} <span className="font-mono text-slate-400">({f.location})</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {diff.new.length > 0 && (
                    <div>
                      <div className="mb-1 font-mono text-[11px] font-semibold uppercase text-rose-300">
                        New ({diff.new.length})
                      </div>
                      <ul className="space-y-1 text-slate-200">
                        {diff.new.map((f) => (
                          <li key={f.id} className="truncate">
                            + {f.title} <span className="font-mono text-slate-400">({f.location})</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {diff.remaining.length > 0 && (
                    <div>
                      <div className="mb-1 font-mono text-[11px] font-semibold uppercase text-amber-200">
                        Remaining ({diff.remaining.length})
                      </div>
                      <ul className="space-y-1 text-slate-200">
                        {diff.remaining.map((f) => (
                          <li key={f.id} className="truncate">
                            • {f.title} <span className="font-mono text-slate-400">({f.location})</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </details>
            </div>
          )}
        </section>
      )}

      {/* Detailed Check Coverage */}
      {scan.status !== "failed" && (
        <section className="rounded-xl border border-borderSubtle bg-panel p-5">
          <h2 className="mb-3 font-display text-sm font-semibold text-slate-100">
            Check Coverage
          </h2>
          <div className="grid gap-3 md:grid-cols-2">
            {[...(scan.checks_ran ?? []), ...(scan.checks_skipped ?? [])].map((chk) => (
              <div
                key={chk.check_id}
                className="rounded-lg border border-slate-800 bg-[#0A0E14] p-3 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-slate-100">{chk.check_name}</span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                      chk.status === "ran"
                        ? "border-lime-400/35 bg-lime-400/10 text-lime-200"
                        : chk.status === "partial"
                        ? "border-amber-400/40 bg-amber-500/10 text-amber-200"
                        : "border-slate-600 bg-slate-800 text-slate-200"
                    }`}
                  >
                    {chk.status.replace("_", " ")}
                  </span>
                </div>
                <div className="mt-1 font-mono text-[11px] text-slate-400">
                  tool: {chk.tool_used} · findings: {chk.finding_count}
                </div>
                {chk.note && <p className="mt-1.5 text-slate-300">{chk.note}</p>}
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Filter & Search Toolbar */}
      <section id="findings-section" className="space-y-4">
        <div className="flex flex-col gap-3 rounded-xl border border-borderSubtle bg-panel p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-1.5 text-xs">
              {(["active", "dismissed", "all"] as StatusFilter[]).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatusFilter(st)}
                  className={`rounded-md border px-3 py-1.5 font-medium capitalize transition ${
                    statusFilter === st
                      ? "border-lime-400/50 bg-lime-400/15 text-lime-200"
                      : "border-slate-700 bg-[#0A0E14] text-slate-300 hover:border-slate-500 hover:text-slate-50"
                  }`}
                >
                  {st} (
                  {st === "active"
                    ? counts.active
                    : st === "dismissed"
                    ? counts.dismissed
                    : scan.findings.length}
                  )
                </button>
              ))}
            </div>

            <div className="relative min-w-[220px] max-w-sm flex-1">
              <label htmlFor="findings-search" className="sr-only">
                Search findings
              </label>
              <Search
                className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400"
                aria-hidden="true"
              />
              <input
                id="findings-search"
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search file, rule, message..."
                className="w-full rounded-md border border-slate-700 bg-[#0A0E14] py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-400 focus:border-lime-400"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-2 text-xs">
            <select
              aria-label="Severity filter"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0A0E14] px-2.5 py-1.5 text-slate-100"
            >
              <option value="all">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>

            <select
              aria-label="Confidence filter"
              value={confidenceFilter}
              onChange={(e) => setConfidenceFilter(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0A0E14] px-2.5 py-1.5 text-slate-100"
            >
              <option value="all">All confidence</option>
              <option value="high">High confidence</option>
              <option value="medium">Medium confidence</option>
              <option value="low">Low confidence</option>
            </select>

            <select
              aria-label="Verification filter"
              value={verificationFilter}
              onChange={(e) => setVerificationFilter(e.target.value as VerificationFilter)}
              className="rounded-md border border-slate-700 bg-[#0A0E14] px-2.5 py-1.5 text-slate-100"
            >
              <option value="all">All verification states</option>
              <option value="unverified">Unverified only</option>
              <option value="verified">Verified only</option>
            </select>

            <select
              aria-label="Check category filter"
              value={checkFilter}
              onChange={(e) => setCheckFilter(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0A0E14] px-2.5 py-1.5 text-slate-100"
            >
              <option value="all">All checks</option>
              {allChecks.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>

            <div className="ml-auto flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setForceExpandGroups(true)}
                className="rounded-md border border-slate-700 bg-[#0A0E14] px-2.5 py-1.5 text-slate-200 transition hover:border-lime-400/50 hover:text-lime-200"
              >
                Expand groups
              </button>
              <button
                type="button"
                onClick={() => setForceExpandGroups(false)}
                className="rounded-md border border-slate-700 bg-[#0A0E14] px-2.5 py-1.5 text-slate-200 transition hover:border-lime-400/50 hover:text-lime-200"
              >
                Collapse groups
              </button>
            </div>
          </div>
        </div>

        {groups.length === 0 ? (
          <div className="rounded-xl border border-borderSubtle bg-panel p-8 text-center text-sm text-slate-300">
            No findings match your current filters.
          </div>
        ) : (
          <div className="space-y-3">
            {groups.map((group) => (
              <FindingGroupCard
                key={group.key}
                group={group}
                forceExpanded={forceExpandGroups}
                onDismiss={handleDismiss}
                onDismissBulk={handleDismissBulk}
                onRestore={handleRestore}
              />
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
