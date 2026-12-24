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
} from "lucide-react";
import { CoverageBadges } from "@/components/CoverageBadges";
import { FindingGroupCard, type FindingGroup } from "@/components/FindingGroupCard";
import {
  dismissFindingApi,
  fetchScanDetail,
  restoreFindingApi,
  scoreTone,
} from "@/lib/api";
import type { Finding, ScanDetail } from "@/lib/types";

type StatusFilter = "active" | "dismissed" | "all";
type VerificationFilter = "all" | "unverified" | "verified";

function fileFromLocation(loc: string): string {
  // Split off trailing :line if present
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

  useEffect(() => {
    if (!scanId) return;
    setLoading(true);
    fetchScanDetail(scanId)
      .then(setScan)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load scan report."))
      .finally(() => setLoading(false));
  }, [scanId]);

  async function handleDismiss(findingId: string, reason: string) {
    if (!scan) return;
    const updated = await dismissFindingApi(scan.id, findingId, reason);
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
      <div className="flex items-center gap-2 rounded-xl border border-borderSubtle bg-panel p-8 text-sm text-slate-400">
        <Loader2 className="h-4 w-4 animate-spin" />
        Loading scan report...
      </div>
    );
  }

  if (error || !scan) {
    return (
      <div className="space-y-4">
        <Link href="/scans" className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200">
          <ArrowLeft className="h-4 w-4" />
          Back to History
        </Link>
        <div className="rounded-xl border border-red-500/40 bg-red-500/10 p-6 text-sm text-red-300">
          {error || "Report not found."}
        </div>
      </div>
    );
  }

  const origTone = scoreTone(scan.score, scan.coverage);
  const adjTone = scoreTone(scan.adjusted_score, scan.coverage);
  const hasDismissed = scan.dismissed_count > 0;
  const bd = scan.score_breakdown;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link href="/scans" className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200">
          <ArrowLeft className="h-4 w-4" />
          Back to History
        </Link>
        <span className="font-mono text-xs text-slate-500">
          Scan ID: {scan.id} · DB: {scan.database_engine ?? "unknown"}
        </span>
      </div>

      {/* Top Score + Coverage Summary */}
      <section className="rounded-xl border border-borderSubtle bg-panel p-6">
        <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
          <div className="flex flex-wrap items-center gap-5">
            <div
              className={`flex h-24 w-24 shrink-0 flex-col items-center justify-center rounded-full border-4 bg-[#0d1420] ${origTone.ring}`}
            >
              <span className={`font-mono text-3xl font-bold ${origTone.text}`}>
                {scan.score !== null ? scan.score : "—"}
              </span>
              <span className="text-[10px] uppercase tracking-wider text-slate-400">
                {hasDismissed ? "Original" : "Score"}
              </span>
            </div>

            {hasDismissed && (
              <div
                className={`flex h-24 w-24 shrink-0 flex-col items-center justify-center rounded-full border-4 border-dashed bg-[#0d1420] ${adjTone.ring}`}
              >
                <span className={`font-mono text-3xl font-bold ${adjTone.text}`}>
                  {scan.adjusted_score !== null ? scan.adjusted_score : "—"}
                </span>
                <span className="text-[10px] uppercase tracking-wider text-slate-400">
                  Adjusted
                </span>
              </div>
            )}

            <div className="min-w-0 space-y-2">
              <h1 className="truncate font-mono text-lg font-semibold text-slate-100">
                {scan.target_label}
              </h1>
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 uppercase">
                  {scan.mode}
                </span>
                {scan.files_scanned !== null && <span>{scan.files_scanned} files scanned</span>}
                <span>{scan.findings.length} total findings</span>
                {counts.unverified > 0 && (
                  <span className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-amber-300">
                    <AlertTriangle className="h-3 w-3" />
                    {counts.unverified} unverified
                  </span>
                )}
              </div>
              {scan.status === "failed" ? (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="inline-flex items-center rounded border border-red-500/40 bg-red-500/10 px-2 py-0.5 font-medium text-red-300">
                    Failed
                  </span>
                  <span className="text-slate-300">
                    {scan.error_message || "Scan failed before any checks could run."}
                  </span>
                </div>
              ) : (
                <>
                  <CoverageBadges coverage={scan.coverage} />
                  <p className="text-xs text-slate-400">
                    {scan.score_label ?? origTone.label}
                  </p>
                </>
              )}
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowScoring((v) => !v)}
            className="inline-flex shrink-0 items-center gap-1.5 self-start rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800 md:self-center"
          >
            {showScoring ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
            How score was calculated
          </button>
        </div>

        {/* Disclaimer Banner */}
        <div className="mt-5 flex items-start gap-2 rounded-lg border border-slate-700 bg-[#0d1420] px-3.5 py-2.5 text-xs text-slate-400">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-sky-400" />
          <span>
            {bd?.disclaimer ??
              "No app should ever be considered 100% secure based on automated checks alone. Review which checks ran, were partial, or were not checked."}
          </span>
        </div>

        {/* Expandable scoring breakdown */}
        {showScoring && bd && (
          <div className="mt-4 space-y-3 rounded-lg border border-borderSubtle bg-[#090d14] p-4 text-xs">
            <div className="flex flex-wrap gap-6 text-slate-300">
              <span>Base score: <strong>{bd.base_score ?? 100}</strong></span>
              <span>Total capped deduction: <strong>-{bd.total_applied_deduction ?? 0}</strong></span>
              <span>Critical ceiling (59): <strong>{bd.critical_cap_applied ? "Applied" : "Not applied"}</strong></span>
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
                      <tr key={cat.category} className="border-b border-slate-900 text-slate-200">
                        <td className="py-1.5 pr-4">{cat.category}</td>
                        <td className="py-1.5 pr-4">{cat.finding_count}</td>
                        <td className="py-1.5 pr-4">-{cat.raw_deduction}</td>
                        <td className="py-1.5 pr-4">{cat.cap}</td>
                        <td className="py-1.5">
                          -{cat.applied_deduction}
                          {cat.was_capped && <span className="ml-1.5 text-amber-300">(capped)</span>}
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

      {/* Detailed Check Coverage */}
      <section className="rounded-xl border border-borderSubtle bg-panel p-5">
        <h2 className="mb-3 text-sm font-medium text-slate-200">Check Coverage</h2>
        <div className="grid gap-3 md:grid-cols-2">
          {[...(scan.checks_ran ?? []), ...(scan.checks_skipped ?? [])].map((chk) => (
            <div
              key={chk.check_id}
              className="rounded-lg border border-slate-800 bg-[#0d1420] p-3 text-xs"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-slate-200">{chk.check_name}</span>
                <span
                  className={`rounded border px-1.5 py-0.5 uppercase ${
                    chk.status === "ran"
                      ? "border-sky-500/30 bg-sky-500/10 text-sky-300"
                      : chk.status === "partial"
                      ? "border-amber-500/40 bg-amber-500/10 text-amber-300"
                      : "border-slate-600 bg-slate-800 text-slate-300"
                  }`}
                >
                  {chk.status.replace("_", " ")}
                </span>
              </div>
              <div className="mt-1 font-mono text-[11px] text-slate-500">
                tool: {chk.tool_used} · findings: {chk.finding_count}
              </div>
              {chk.note && <p className="mt-1.5 text-slate-400">{chk.note}</p>}
            </div>
          ))}
        </div>
      </section>

      {/* Filter & Search Toolbar */}
      <section className="space-y-4">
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
                      ? "border-sky-500/50 bg-sky-500/15 text-sky-200"
                      : "border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {st} ({st === "active" ? counts.active : st === "dismissed" ? counts.dismissed : scan.findings.length})
                </button>
              ))}
            </div>

            <div className="relative flex-1 min-w-[220px] max-w-sm">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search file, rule, message..."
                className="w-full rounded-md border border-slate-700 bg-[#0d1420] py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-2 text-xs">
            <select
              aria-label="Severity filter"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0d1420] px-2.5 py-1.5 text-slate-200"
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
              className="rounded-md border border-slate-700 bg-[#0d1420] px-2.5 py-1.5 text-slate-200"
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
              className="rounded-md border border-slate-700 bg-[#0d1420] px-2.5 py-1.5 text-slate-200"
            >
              <option value="all">All verification states</option>
              <option value="unverified">Unverified only</option>
              <option value="verified">Verified only</option>
            </select>

            <select
              aria-label="Check category filter"
              value={checkFilter}
              onChange={(e) => setCheckFilter(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0d1420] px-2.5 py-1.5 text-slate-200"
            >
              <option value="all">All checks</option>
              {allChecks.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Grouped Findings List */}
        {groups.length === 0 ? (
          <div className="rounded-xl border border-borderSubtle bg-panel p-8 text-center text-sm text-slate-400">
            No findings match your current filters.
          </div>
        ) : (
          <div className="space-y-3">
            {groups.map((group) => (
              <FindingGroupCard
                key={group.key}
                group={group}
                onDismiss={handleDismiss}
                onRestore={handleRestore}
              />
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
