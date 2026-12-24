import type { CoverageMap, HealthInfo, ScanDetail, ScanSummary } from "./types";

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
      ring: "border-red-500/80",
      text: "text-red-400",
      badge: "bg-red-500/10 text-red-300 border-red-500/30",
      label: incomplete ? "Issues found · Incomplete coverage" : "Critical / high risk",
    };
  }
  if (incomplete) {
    return {
      ring: "border-amber-400/80",
      text: "text-amber-300",
      badge: "bg-amber-500/10 text-amber-300 border-amber-500/30",
      label: "Incomplete coverage",
    };
  }
  if (score < 85) {
    return {
      ring: "border-amber-400/80",
      text: "text-amber-300",
      badge: "bg-amber-500/10 text-amber-300 border-amber-500/30",
      label: "Review findings",
    };
  }
  return {
    ring: "border-sky-400/80",
    text: "text-sky-300",
    badge: "bg-sky-500/10 text-sky-300 border-sky-500/30",
    label: "No issues in checks that ran",
  };
}

export async function fetchHealth(): Promise<HealthInfo> {
  const res = await fetch("/api/health", { cache: "no-store" });
  if (!res.ok) throw new Error("Scanner backend is unreachable.");
  return res.json();
}

export async function fetchScans(): Promise<ScanSummary[]> {
  const res = await fetch("/api/scans", { cache: "no-store" });
  if (!res.ok) throw new Error("Failed to load scan history.");
  return res.json();
}

export async function fetchScanDetail(id: string): Promise<ScanDetail> {
  const res = await fetch(`/api/scans/${encodeURIComponent(id)}`, { cache: "no-store" });
  if (!res.ok) throw new Error("Scan report not found.");
  return res.json();
}

export async function uploadZipScan(file: File): Promise<ScanDetail> {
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

export async function submitGithubScan(repoUrl: string): Promise<ScanDetail> {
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

export async function restoreFindingApi(scanId: string, findingId: string): Promise<ScanDetail> {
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
  const res = await fetch("/api/scans", { method: "DELETE" });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: "Failed to delete history." }));
    throw new Error(err.detail || "Failed to delete history.");
  }
  return res.json();
}
