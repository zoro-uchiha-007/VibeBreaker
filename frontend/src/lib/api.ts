import {
  IS_DEMO_MODE,
  demoCompareScans,
  demoDismissFindings,
  demoRestoreFinding,
  getDemoScanDetail,
  getDemoScans,
} from "./demo";
import type {
  CoverageMap,
  DomainVerification,
  HealthInfo,
  ScanDetail,
  ScanDiff,
  ScanSummary,
  VerifyCheckResult,
} from "./types";

export { IS_DEMO_MODE };

export function hasIncompleteCoverage(cov: CoverageMap | null | undefined): boolean {
  if (!cov) return true;
  return (
    (cov.partial?.length ?? 0) > 0 ||
    (cov.not_checked?.length ?? 0) > 0 ||
    (cov.not_run?.length ?? 0) > 0 ||
    (cov.error?.length ?? 0) > 0
  );
}

/**
 * Returns neutral/amber styles whenever coverage is incomplete —
 * a partial or skipped scan NEVER receives a green "all clear" style.
 */
export function scoreTone(score: number | null, coverage: CoverageMap | null | undefined): {
  ring: string;
  text: string;
  badge: string;
  label: string;
} {
  if (score === null) {
    return {
      ring: "border-slate-600",
      text: "text-slate-300",
      badge: "bg-slate-800 text-slate-300 border-slate-700",
      label: "Not scored",
    };
  }
  const incomplete = hasIncompleteCoverage(coverage);
  if (score < 60) {
    return {
      ring: "border-rose-400/80",
      text: "text-rose-400",
      badge: "bg-rose-500/10 text-rose-200 border-rose-400/40",
      label: incomplete ? "Issues found · Incomplete coverage" : "Critical / high risk",
    };
  }
  if (incomplete) {
    return {
      ring: "border-amber-400/80",
      text: "text-amber-300",
      badge: "bg-amber-500/10 text-amber-200 border-amber-400/40",
      label: "Incomplete coverage",
    };
  }
  if (score < 85) {
    return {
      ring: "border-amber-400/80",
      text: "text-amber-300",
      badge: "bg-amber-500/10 text-amber-200 border-amber-400/40",
      label: "Review findings",
    };
  }
  return {
    ring: "border-lime-400/80",
    text: "text-lime-300",
    badge: "bg-lime-400/10 text-lime-200 border-lime-400/40",
    label: "No issues in checks that ran",
  };
}

export async function submitInviteCodeApi(code: string): Promise<{ ok: boolean }> {
  if (IS_DEMO_MODE) return { ok: true };
  const res = await fetch("/api/invite/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Invalid invite code." }));
    throw new Error(err.detail || "Invalid invite code.");
  }
  return res.json();
}

export async function fetchHealth(): Promise<HealthInfo> {
  if (IS_DEMO_MODE) {
    return {
      status: "demo",
      app: "VibeBreaker",
      bind_host: "static-demo",
      database: {
        engine: "static-json",
        note: "Demo mode uses static sample reports generated from demo-app/. No backend or database is connected.",
        postgresql_tested: false,
      },
      tools: {
        gitleaks: true,
        "osv-scanner": true,
        semgrep: true,
      },
      single_user_localhost_only: false,
    };
  }
  const res = await fetch("/api/health", { cache: "no-store" });
  if (!res.ok) throw new Error("Scanner backend is unreachable.");
  return res.json();
}

export async function fetchScans(): Promise<ScanSummary[]> {
  if (IS_DEMO_MODE) return getDemoScans();
  const res = await fetch("/api/scans", { cache: "no-store" });
  if (!res.ok) throw new Error("Failed to load scan history.");
  return res.json();
}

export async function fetchScanDetail(id: string): Promise<ScanDetail> {
  if (IS_DEMO_MODE) return getDemoScanDetail(id);
  const res = await fetch(`/api/scans/${encodeURIComponent(id)}`, { cache: "no-store" });
  if (!res.ok) throw new Error("Scan report not found.");
  return res.json();
}

export async function uploadZipScan(file: File): Promise<ScanDetail> {
  if (IS_DEMO_MODE) throw new Error("Demo mode cannot scan uploads. Run VibeBreaker locally to scan your own code.");
  const form = new FormData();
  form.append("file", file);
  const res = await fetch("/api/scans/code", { method: "POST", body: form });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "ZIP scan failed." }));
    throw new Error(err.detail || "ZIP scan failed.");
  }
  return res.json();
}

export async function uploadFolderScan(
  entries: { file: File; relativePath: string }[],
  folderName: string
): Promise<ScanDetail> {
  if (IS_DEMO_MODE) throw new Error("Demo mode cannot scan uploads. Run VibeBreaker locally to scan your own code.");
  const form = new FormData();
  form.append("folder_name", folderName);
  form.append("paths", JSON.stringify(entries.map((e) => e.relativePath)));
  for (const entry of entries) {
    form.append("files", entry.file, entry.file.name);
  }
  const res = await fetch("/api/scans/folder", { method: "POST", body: form });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Folder scan failed." }));
    throw new Error(err.detail || "Folder scan failed.");
  }
  return res.json();
}

export interface ScanProgressState {
  scan_id: string;
  status: "queued" | "running" | "completed" | "failed";
  stage: string;
  completed_steps: number;
  total_steps: number;
  percent: number;
  error_message: string | null;
}

export async function startGithubScanAsync(repoUrl: string): Promise<{ scan_id: string; status: string; total_steps: number }> {
  if (IS_DEMO_MODE) throw new Error("Demo mode cannot clone repositories. Run VibeBreaker locally to scan your own code.");
  const res = await fetch("/api/scans/github/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ repo_url: repoUrl }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: `GitHub scan failed to start (HTTP ${res.status}).` }));
    throw new Error(err.detail || `GitHub scan failed to start (HTTP ${res.status}).`);
  }
  return res.json();
}

export async function fetchScanProgress(scanId: string): Promise<ScanProgressState> {
  if (IS_DEMO_MODE) throw new Error("Not available in demo mode.");
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/progress`, { cache: "no-store" });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: `Failed to fetch progress (HTTP ${res.status}).` }));
    throw new Error(err.detail || `Failed to fetch progress (HTTP ${res.status}).`);
  }
  return res.json();
}

export async function submitGithubScan(repoUrl: string): Promise<ScanDetail> {
  if (IS_DEMO_MODE) throw new Error("Demo mode cannot clone repositories. Run VibeBreaker locally to scan your own code.");
  const res = await fetch("/api/scans/github", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ repo_url: repoUrl }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "GitHub scan failed." }));
    throw new Error(err.detail || "GitHub scan failed.");
  }
  return res.json();
}

export async function dismissFindingApi(
  scanId: string,
  findingId: string,
  reason: string
): Promise<ScanDetail> {
  if (IS_DEMO_MODE) return demoDismissFindings(scanId, [findingId], reason);
  const res = await fetch(
    `/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/dismiss`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason }),
    }
  );
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Failed to dismiss finding." }));
    throw new Error(err.detail || "Failed to dismiss finding.");
  }
  return res.json();
}

export async function dismissFindingsBulkApi(
  scanId: string,
  findingIds: string[],
  reason: string
): Promise<ScanDetail> {
  if (IS_DEMO_MODE) return demoDismissFindings(scanId, findingIds, reason);
  const res = await fetch(
    `/api/scans/${encodeURIComponent(scanId)}/findings/dismiss-bulk`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ finding_ids: findingIds, reason }),
    }
  );
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Failed to dismiss group." }));
    throw new Error(err.detail || "Failed to dismiss group.");
  }
  return res.json();
}

export async function compareScansApi(currentId: string, previousId: string): Promise<ScanDiff> {
  if (IS_DEMO_MODE) return demoCompareScans(currentId, previousId);
  const res = await fetch(
    `/api/scans/${encodeURIComponent(currentId)}/compare?previous_id=${encodeURIComponent(previousId)}`,
    { cache: "no-store" }
  );
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Failed to compare scans." }));
    throw new Error(err.detail || "Failed to compare scans.");
  }
  return res.json();
}

export async function restoreFindingApi(scanId: string, findingId: string): Promise<ScanDetail> {
  if (IS_DEMO_MODE) return demoRestoreFinding(scanId, findingId);
  const res = await fetch(
    `/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/restore`,
    { method: "POST" }
  );
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Failed to restore finding." }));
    throw new Error(err.detail || "Failed to restore finding.");
  }
  return res.json();
}

export async function deleteMyHistoryApi(): Promise<{ deleted_scans: number }> {
  if (IS_DEMO_MODE) throw new Error("Demo sample reports cannot be deleted.");
  const res = await fetch("/api/scans", { method: "DELETE" });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Failed to delete history." }));
    throw new Error(err.detail || "Failed to delete history.");
  }
  return res.json();
}

export async function submitLiveScan(url: string): Promise<ScanDetail> {
  if (IS_DEMO_MODE) throw new Error("Demo mode cannot run live scans. Run VibeBreaker locally to scan your own code.");
  const res = await fetch("/api/scans/live", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Live scan failed." }));
    throw new Error(err.detail || "Live scan failed.");
  }
  return res.json();
}

export async function fetchVerifications(): Promise<DomainVerification[]> {
  if (IS_DEMO_MODE) return [];
  const res = await fetch("/api/verify", { cache: "no-store" });
  if (!res.ok) throw new Error("Failed to load domain verifications.");
  return res.json();
}

export async function startVerificationApi(
  domain: string,
  method: "dns_txt" | "well_known"
): Promise<DomainVerification> {
  if (IS_DEMO_MODE) throw new Error("Domain verification is disabled in demo mode.");
  const res = await fetch("/api/verify/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain, method }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Failed to start verification." }));
    throw new Error(err.detail || "Failed to start verification.");
  }
  return res.json();
}

export async function checkVerificationApi(id: string): Promise<VerifyCheckResult> {
  if (IS_DEMO_MODE) throw new Error("Domain verification is disabled in demo mode.");
  const res = await fetch(`/api/verify/${encodeURIComponent(id)}/check`, { method: "POST" });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Verification check failed." }));
    throw new Error(err.detail || "Verification check failed.");
  }
  return res.json();
}
