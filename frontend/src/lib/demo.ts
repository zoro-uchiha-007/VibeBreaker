import demoScansRaw from "@/data/demo-scans.json";
import type { Finding, ScanDetail, ScanDiff, ScanSummary, ScoreBreakdown, CategoryBreakdown } from "./types";

export const IS_DEMO_MODE = process.env.NEXT_PUBLIC_DEMO_MODE === "true";
export const DEMO_BANNER_TEXT = "Demo with sample data. Run locally to scan your own code.";

const DISMISS_STORAGE_KEY = "vb_demo_dismissals_v1";

interface DismissalEntry {
  reason: string;
  dismissed_at: string;
}

type DismissalMap = Record<string, Record<string, DismissalEntry>>;

function loadDismissals(): DismissalMap {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.localStorage.getItem(DISMISS_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as DismissalMap) : {};
  } catch {
    return {};
  }
}

function saveDismissals(map: DismissalMap): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(DISMISS_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // ignore storage quota errors
  }
}

const SEVERITY_DEDUCTION: Record<string, number> = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 2,
  info: 0,
};

const CATEGORY_CAP: Record<string, number> = {
  secrets: 40,
  dependencies: 30,
  database_rules: 30,
  auth_idor: 30,
  client_trust: 25,
  webhooks: 25,
  injection_xss: 35,
  rate_limiting: 15,
};

function recomputeScore(activeFindings: Finding[]): { score: number; breakdown: ScoreBreakdown } {
  const byCat: Record<string, Finding[]> = {};
  let hasCritical = false;
  for (const f of activeFindings) {
    if (f.severity === "critical") hasCritical = true;
    (byCat[f.check_id] ||= []).push(f);
  }
  const categories: CategoryBreakdown[] = [];
  let totalApplied = 0;
  for (const [cat, list] of Object.entries(byCat)) {
    const raw = list.reduce((sum, f) => sum + (SEVERITY_DEDUCTION[f.severity] ?? 0), 0);
    const cap = CATEGORY_CAP[cat] ?? 30;
    const applied = Math.min(raw, cap);
    totalApplied += applied;
    categories.push({
      category: cat,
      finding_count: list.length,
      raw_deduction: raw,
      cap,
      applied_deduction: applied,
      was_capped: raw > cap,
    });
  }
  let score = Math.max(0, 100 - totalApplied);
  let criticalCapApplied = false;
  if (hasCritical && score > 59) {
    score = 59;
    criticalCapApplied = true;
  }
  return {
    score,
    breakdown: {
      base_score: 100,
      total_applied_deduction: totalApplied,
      critical_cap_applied: criticalCapApplied,
      final_score: score,
      categories,
    },
  };
}

function hydrateScan(raw: ScanDetail): ScanDetail {
  const allDismissals = loadDismissals()[raw.id] ?? {};
  const findings: Finding[] = raw.findings.map((f) => {
    const d = allDismissals[f.id];
    if (!d) return { ...f, dismissed: false, dismissal_reason: null, dismissed_at: null };
    return { ...f, dismissed: true, dismissal_reason: d.reason, dismissed_at: d.dismissed_at };
  });
  const dismissedCount = findings.filter((f) => f.dismissed).length;
  const activeFindings = findings.filter((f) => !f.dismissed);
  const adjusted = recomputeScore(activeFindings);
  return {
    ...raw,
    findings,
    dismissed_count: dismissedCount,
    adjusted_score: adjusted.score,
    adjusted_score_breakdown: adjusted.breakdown,
  };
}

function rawScans(): ScanDetail[] {
  return demoScansRaw as unknown as ScanDetail[];
}

export function getDemoScans(): ScanSummary[] {
  return rawScans().map((r) => {
    const h = hydrateScan(r);
    const { findings: _f, score_breakdown: _sb, adjusted_score_breakdown: _asb, checks_ran: _cr, checks_skipped: _cs, ...summary } = h;
    return summary;
  });
}

export function getDemoScanDetail(id: string): ScanDetail {
  const found = rawScans().find((s) => s.id === id);
  if (!found) throw new Error("Demo scan report not found.");
  return hydrateScan(found);
}

export function demoDismissFindings(scanId: string, findingIds: string[], reason: string): ScanDetail {
  const map = loadDismissals();
  const bucket = (map[scanId] ||= {});
  const now = new Date().toISOString();
  for (const fid of findingIds) {
    bucket[fid] = { reason: reason.trim() || "Dismissed in demo", dismissed_at: now };
  }
  saveDismissals(map);
  return getDemoScanDetail(scanId);
}

export function demoRestoreFinding(scanId: string, findingId: string): ScanDetail {
  const map = loadDismissals();
  if (map[scanId]) {
    delete map[scanId][findingId];
    saveDismissals(map);
  }
  return getDemoScanDetail(scanId);
}

export function demoCompareScans(currentId: string, previousId: string): ScanDiff {
  const current = getDemoScanDetail(currentId);
  const previous = getDemoScanDetail(previousId);
  const curByFp = new Map(current.findings.filter((f) => !f.dismissed).map((f) => [f.fingerprint, f]));
  const prevByFp = new Map(previous.findings.filter((f) => !f.dismissed).map((f) => [f.fingerprint, f]));
  const fixed: Finding[] = [];
  const added: Finding[] = [];
  const remaining: Finding[] = [];
  for (const [fp, f] of prevByFp) {
    if (!curByFp.has(fp)) fixed.push(f);
  }
  for (const [fp, f] of curByFp) {
    if (!prevByFp.has(fp)) added.push(f);
    else remaining.push(f);
  }
  const scoreDelta =
    current.score !== null && previous.score !== null ? current.score - previous.score : null;
  return {
    current_scan_id: current.id,
    previous_scan_id: previous.id,
    current_target: current.target_label,
    previous_target: previous.target_label,
    current_score: current.score,
    previous_score: previous.score,
    score_delta: scoreDelta,
    fixed_count: fixed.length,
    new_count: added.length,
    remaining_count: remaining.length,
    fixed,
    new: added,
    remaining,
  };
}
