"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import {
  Upload,
  FolderOpen,
  Github,
  Globe,
  ShieldCheck,
  AlertCircle,
  Loader2,
  Database,
  Info,
  Shield,
} from "lucide-react";
import Link from "next/link";
import {
  IS_DEMO_MODE,
  fetchHealth,
  fetchScanProgress,
  startGithubScanAsync,
  submitInviteCodeApi,
  submitLiveScan,
  uploadFolderScan,
  uploadZipScan,
  type ScanProgressState,
} from "@/lib/api";
import type { HealthInfo } from "@/lib/types";

type Tab = "upload" | "github" | "live";

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  "dist",
  "build",
  "out",
  ".venv",
  "venv",
  "__pycache__",
  ".cache",
  "coverage",
]);

const SCAN_STAGES = [
  "Uploading safely to an isolated temp folder...",
  "Running Gitleaks, OSV-Scanner & Semgrep (static only)...",
  "Masking secrets & building report...",
];

interface FolderEntry {
  file: File;
  relativePath: string;
}

interface FolderSummary {
  folderName: string;
  entries: FolderEntry[];
  totalBytes: number;
  envFileCount: number;
  skippedByDir: Record<string, number>;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function shouldSkipPath(relPath: string): string | null {
  const parts = relPath.replace(/\\/g, "/").split("/");
  for (let i = 0; i < parts.length - 1; i++) {
    if (SKIP_DIRS.has(parts[i])) return parts[i];
  }
  return null;
}

function isEnvFile(relPath: string): boolean {
  const base = relPath.replace(/\\/g, "/").split("/").pop() ?? "";
  return base === ".env" || base.startsWith(".env.");
}

async function readAllDirectoryEntries(reader: FileSystemDirectoryReader): Promise<FileSystemEntry[]> {
  const all: FileSystemEntry[] = [];
  while (true) {
    const batch = await new Promise<FileSystemEntry[]>((resolve, reject) =>
      reader.readEntries(resolve, reject)
    );
    if (!batch.length) break;
    all.push(...batch);
  }
  return all;
}

async function collectDroppedEntry(
  entry: FileSystemEntry,
  prefix: string,
  included: FolderEntry[],
  skippedByDir: Record<string, number>
): Promise<void> {
  const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
  if (entry.isDirectory) {
    if (SKIP_DIRS.has(entry.name)) {
      skippedByDir[entry.name] = (skippedByDir[entry.name] ?? 0) + 1;
      return;
    }
    const dirReader = (entry as FileSystemDirectoryEntry).createReader();
    const children = await readAllDirectoryEntries(dirReader);
    for (const child of children) {
      await collectDroppedEntry(child, rel, included, skippedByDir);
    }
    return;
  }
  const file = await new Promise<File>((resolve, reject) =>
    (entry as FileSystemFileEntry).file(resolve, reject)
  );
  included.push({ file, relativePath: rel });
}

export default function HomePage() {
  const router = useRouter();
  const zipInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  const [tab, setTab] = useState<Tab>("upload");
  const [selectedZip, setSelectedZip] = useState<File | null>(null);
  const [folderSummary, setFolderSummary] = useState<FolderSummary | null>(null);
  const [dragging, setDragging] = useState(false);
  const [repoUrl, setRepoUrl] = useState("");
  const [liveUrl, setLiveUrl] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [stageIdx, setStageIdx] = useState(0);
  const [realProgress, setRealProgress] = useState<ScanProgressState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [inviteCode, setInviteCode] = useState("");
  const [inviteUnlocked, setInviteUnlocked] = useState(false);
  const [inviteBusy, setInviteBusy] = useState(false);
  const [inviteMsg, setInviteMsg] = useState<{ ok: boolean; text: string } | null>(null);

  async function handleInviteUnlock(e: React.FormEvent) {
    e.preventDefault();
    if (!inviteCode.trim()) return;
    setInviteBusy(true);
    setInviteMsg(null);
    try {
      await submitInviteCodeApi(inviteCode.trim());
      setInviteUnlocked(true);
      setInviteCode("");
      setInviteMsg({ ok: true, text: "Invite code accepted for this browser session." });
    } catch (err) {
      setInviteMsg({ ok: false, text: err instanceof Error ? err.message : "Invalid invite code." });
    } finally {
      setInviteBusy(false);
    }
  }

  useEffect(() => {
    fetchHealth()
      .then(setHealth)
      .catch(() => setHealth(null));
  }, []);

  useEffect(() => {
    if (!submitting) {
      setStageIdx(0);
      return;
    }
    const timer = window.setInterval(() => {
      setStageIdx((i) => Math.min(i + 1, SCAN_STAGES.length - 1));
    }, 3500);
    return () => window.clearInterval(timer);
  }, [submitting]);

  useEffect(() => {
    function resetForm() {
      setTab("upload");
      setSelectedZip(null);
      setFolderSummary(null);
      setDragging(false);
      setRepoUrl("");
      setLiveUrl("");
      setError(null);
      setSubmitting(false);
      setRealProgress(null);
      if (zipInputRef.current) zipInputRef.current.value = "";
      if (folderInputRef.current) folderInputRef.current.value = "";
    }
    window.addEventListener("vibebreaker:reset-scan", resetForm);
    return () => window.removeEventListener("vibebreaker:reset-scan", resetForm);
  }, []);

  function summarizeFolderFiles(files: FileList) {
    const entries: FolderEntry[] = [];
    const skippedByDir: Record<string, number> = {};
    let totalBytes = 0;
    let envFileCount = 0;
    let folderName = "selected-folder";

    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      const rel = (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
      if (i === 0 && rel.includes("/")) {
        folderName = rel.split("/")[0];
      }
      const skipDir = shouldSkipPath(rel);
      if (skipDir) {
        skippedByDir[skipDir] = (skippedByDir[skipDir] ?? 0) + 1;
        continue;
      }
      entries.push({ file: f, relativePath: rel });
      totalBytes += f.size;
      if (isEnvFile(rel)) envFileCount += 1;
    }

    setSelectedZip(null);
    setFolderSummary({ folderName, entries, totalBytes, envFileCount, skippedByDir });
    setError(null);
  }

  async function handleDrop(e: React.DragEvent) {
    e.preventDefault();
    setDragging(false);
    setError(null);

    const items = e.dataTransfer.items;
    if (items && items.length > 0 && typeof items[0].webkitGetAsEntry === "function") {
      const firstEntry = items[0].webkitGetAsEntry();
      if (firstEntry && firstEntry.isDirectory) {
        const included: FolderEntry[] = [];
        const skippedByDir: Record<string, number> = {};
        await collectDroppedEntry(firstEntry, "", included, skippedByDir);
        const totalBytes = included.reduce((acc, x) => acc + x.file.size, 0);
        const envFileCount = included.filter((x) => isEnvFile(x.relativePath)).length;
        setSelectedZip(null);
        setFolderSummary({
          folderName: firstEntry.name,
          entries: included,
          totalBytes,
          envFileCount,
          skippedByDir,
        });
        return;
      }
    }

    const file = e.dataTransfer.files?.[0];
    if (file) {
      if (file.name.toLowerCase().endsWith(".zip")) {
        setFolderSummary(null);
        setSelectedZip(file);
      } else {
        setError("Drop a .zip archive or a project folder.");
      }
    }
  }

  async function handleUploadSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!selectedZip && !folderSummary) {
      setError("Please choose a .zip archive or a project folder first.");
      return;
    }
    setSubmitting(true);
    try {
      const report = selectedZip
        ? await uploadZipScan(selectedZip)
        : await uploadFolderScan(folderSummary!.entries, folderSummary!.folderName);
      router.push(`/scans/${report.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan failed.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleGithubSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!repoUrl.trim()) {
      setError("Enter a public GitHub repository URL.");
      return;
    }
    setError(null);
    setSubmitting(true);
    setRealProgress(null);
    try {
      const started = await startGithubScanAsync(repoUrl.trim());
      setRealProgress({
        scan_id: started.scan_id,
        status: "running",
        stage: "Cloning public GitHub repository...",
        completed_steps: 0,
        total_steps: started.total_steps,
        percent: 0,
        error_message: null,
      });

      while (true) {
        await new Promise((r) => setTimeout(r, 1200));
        const prog = await fetchScanProgress(started.scan_id);
        setRealProgress(prog);
        if (prog.status === "completed") {
          router.push(`/scans/${started.scan_id}`);
          return;
        }
        if (prog.status === "failed") {
          throw new Error(prog.error_message || "GitHub scan failed.");
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "GitHub scan failed.");
      setRealProgress(null);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleLiveSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!liveUrl.trim()) {
      setError("Enter a verified http:// or https:// URL.");
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const report = await submitLiveScan(liveUrl.trim());
      router.push(`/scans/${report.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Live scan failed.");
    } finally {
      setSubmitting(false);
    }
  }

  const skippedList = folderSummary ? Object.entries(folderSummary.skippedByDir) : [];

  return (
    <div className="space-y-8">
      <section className="space-y-3">
        <div className="inline-flex items-center gap-2 rounded-full border border-lime-400/30 bg-lime-400/10 px-3 py-1 font-mono text-[11px] font-medium uppercase tracking-wider text-lime-300">
          <Shield className="h-3 w-3" aria-hidden="true" />
          {IS_DEMO_MODE ? "Static Demo · No Backend Connected" : "Static-Only · Localhost · Zero Execution"}
        </div>
        <h1 className="font-display text-3xl font-bold tracking-tight text-slate-50 sm:text-5xl">
          Break your vibe-coded app{" "}
          <span className="text-lime-400">before hackers do.</span>
        </h1>
        <p className="max-w-2xl text-sm leading-relaxed text-slate-300 sm:text-base">
          Scan source code with Gitleaks, OSV-Scanner, and local Semgrep rules. Uploads are never
          executed, secrets are masked, and every temporary copy is deleted immediately after scanning.
        </p>

        {IS_DEMO_MODE && (
          <div className="flex flex-wrap gap-3 pt-2">
            <Link
              href="/scans/demo-vulnerable"
              className="inline-flex items-center gap-2 rounded-lg bg-lime-400 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-lime-300"
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              View Vulnerable Demo Report
            </Link>
            <Link
              href="/scans/demo-fixed"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-600 bg-panelElevated px-4 py-2.5 text-sm font-medium text-slate-100 transition hover:border-lime-400/50 hover:text-lime-200"
            >
              View Fixed Demo Report
            </Link>
            <Link
              href="/scans"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#0A0E14] px-4 py-2.5 text-sm font-medium text-slate-300 transition hover:border-lime-400/40 hover:text-lime-200"
            >
              Compare Both in History
            </Link>
          </div>
        )}
      </section>

      <div className="grid gap-6 lg:grid-cols-3">
        <div
          className={`rounded-xl border border-borderSubtle bg-panel p-5 sm:p-6 lg:col-span-2 ${
            IS_DEMO_MODE ? "opacity-60" : ""
          }`}
        >
          {IS_DEMO_MODE && (
            <div className="mb-4 rounded-lg border border-amber-400/40 bg-amber-500/10 p-3 text-xs text-amber-100">
              Upload, GitHub, and Live URL scanning are disabled in this frontend-only demo. Run VibeBreaker
              locally with Docker Compose or Python to scan your own code.
            </div>
          )}

          {!IS_DEMO_MODE && health?.scans_enabled === false && (
            <div role="alert" className="mb-4 rounded-lg border border-rose-400/40 bg-rose-500/10 p-3 text-xs text-rose-200">
              New scans are temporarily paused by the administrator (kill switch active). Existing reports in History remain readable.
            </div>
          )}

          {!IS_DEMO_MODE && health?.invite_required && (
            <form onSubmit={handleInviteUnlock} className="mb-4 space-y-2 rounded-lg border border-lime-400/35 bg-[#0A0E14] p-3.5 text-xs">
              <div className="font-medium text-lime-200">
                Invite-only testing — enter your invite code to unlock scanning
              </div>
              <div className="flex flex-wrap gap-2">
                <input
                  type="password"
                  value={inviteCode}
                  onChange={(e) => setInviteCode(e.target.value)}
                  placeholder="Enter invite code"
                  aria-label="Invite code"
                  className="min-w-[200px] flex-1 rounded-md border border-slate-700 bg-[#07090D] px-3 py-1.5 font-mono text-xs text-slate-100 focus:border-lime-400"
                />
                <button
                  type="submit"
                  disabled={inviteBusy || !inviteCode.trim()}
                  className="rounded-md bg-lime-400 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-lime-300 disabled:opacity-50"
                >
                  {inviteBusy ? "Checking..." : inviteUnlocked ? "Update code" : "Unlock"}
                </button>
              </div>
              {inviteMsg && (
                <p className={inviteMsg.ok ? "text-lime-300" : "text-rose-300"}>{inviteMsg.text}</p>
              )}
            </form>
          )}
          <div
            role="tablist"
            aria-label="Scan mode"
            className="mb-5 flex flex-wrap gap-2 border-b border-borderSubtle pb-4"
          >
            <button
              type="button"
              role="tab"
              aria-selected={tab === "upload"}
              onClick={() => {
                setTab("upload");
                setError(null);
              }}
              className={`inline-flex items-center gap-2 rounded-md border px-3 py-1.5 text-sm font-medium transition ${
                tab === "upload"
                  ? "border-lime-400/50 bg-lime-400/10 text-lime-300"
                  : "border-transparent text-slate-300 hover:bg-slate-800/70 hover:text-slate-50"
              }`}
            >
              <Upload className="h-4 w-4" aria-hidden="true" />
              Upload ZIP or Folder
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "github"}
              onClick={() => {
                setTab("github");
                setError(null);
              }}
              className={`inline-flex items-center gap-2 rounded-md border px-3 py-1.5 text-sm font-medium transition ${
                tab === "github"
                  ? "border-lime-400/50 bg-lime-400/10 text-lime-300"
                  : "border-transparent text-slate-300 hover:bg-slate-800/70 hover:text-slate-50"
              }`}
            >
              <Github className="h-4 w-4" aria-hidden="true" />
              Public GitHub Repo
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "live"}
              onClick={() => {
                setTab("live");
                setError(null);
              }}
              className={`inline-flex items-center gap-2 rounded-md border px-3 py-1.5 text-sm font-medium transition ${
                tab === "live"
                  ? "border-lime-400/50 bg-lime-400/10 text-lime-300"
                  : "border-transparent text-slate-300 hover:bg-slate-800/70 hover:text-slate-50"
              }`}
            >
              <Globe className="h-4 w-4" aria-hidden="true" />
              Live URL
            </button>
          </div>

          {error && (
            <div
              role="alert"
              className="mb-4 flex items-start gap-2 rounded-lg border border-rose-400/40 bg-rose-500/10 p-3 text-sm text-rose-200"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          {tab === "upload" && (
            <form onSubmit={handleUploadSubmit} className="space-y-4">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={handleDrop}
                className={`flex min-h-[240px] flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition ${
                  dragging
                    ? "border-lime-400 bg-lime-400/10 motion-safe:animate-drop-glow"
                    : "border-slate-700 bg-[#0A0E14] hover:border-lime-400/50"
                }`}
              >
                <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-xl border border-lime-400/30 bg-lime-400/10 text-lime-300">
                  <Upload className="h-7 w-7" aria-hidden="true" />
                </div>
                <p className="font-display text-lg font-semibold text-slate-100">
                  Drag &amp; drop a .zip archive or project folder here
                </p>
                <p className="mt-1.5 text-xs text-slate-400">
                  Skips <code className="font-mono text-slate-300">node_modules</code>,{" "}
                  <code className="font-mono text-slate-300">.git</code>, and build output before uploading
                </p>

                <div className="mt-5 flex flex-wrap justify-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => zipInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-panelElevated px-4 py-2 text-xs font-medium text-slate-100 transition hover:border-lime-400/50 hover:text-lime-200"
                  >
                    <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                    Choose ZIP
                  </button>
                  <button
                    type="button"
                    onClick={() => folderInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-panelElevated px-4 py-2 text-xs font-medium text-slate-100 transition hover:border-lime-400/50 hover:text-lime-200"
                  >
                    <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                    Choose Folder
                  </button>
                </div>

                <input
                  ref={zipInputRef}
                  type="file"
                  accept=".zip,application/zip"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0] ?? null;
                    if (f) {
                      setFolderSummary(null);
                      setSelectedZip(f);
                      setError(null);
                    }
                  }}
                />
                <input
                  ref={folderInputRef}
                  type="file"
                  multiple
                  webkitdirectory=""
                  className="hidden"
                  onChange={(e) => {
                    if (e.target.files && e.target.files.length > 0) {
                      summarizeFolderFiles(e.target.files);
                    }
                  }}
                />
              </div>

              {selectedZip && (
                <div className="rounded-lg border border-slate-700 bg-[#0A0E14] p-3.5 font-mono text-xs text-slate-200">
                  Selected ZIP: <span className="font-semibold text-lime-300">{selectedZip.name}</span>{" "}
                  ({formatBytes(selectedZip.size)})
                </div>
              )}

              {folderSummary && (
                <div className="space-y-2 rounded-lg border border-slate-700 bg-[#0A0E14] p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                    <span className="font-semibold text-lime-300">
                      {folderSummary.folderName}/
                    </span>
                    <span className="tabular-nums text-slate-200">
                      {folderSummary.entries.length} files · {formatBytes(folderSummary.totalBytes)}
                    </span>
                  </div>
                  {skippedList.length > 0 && (
                    <p className="font-mono text-slate-300">
                      Skipped before upload:{" "}
                      {skippedList.map(([dir, cnt]) => `${dir} (${cnt})`).join(", ")}
                    </p>
                  )}
                  {folderSummary.envFileCount > 0 && (
                    <div className="flex items-start gap-2 rounded-md border border-amber-400/40 bg-amber-500/10 p-2.5 text-amber-200">
                      <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>
                        {folderSummary.envFileCount}{" "}
                        <code className="font-mono">.env</code> file(s) included — uploaded for
                        secret scanning only, masked in results, and deleted immediately afterwards.
                      </span>
                    </div>
                  )}
                </div>
              )}

              <button
                type="submit"
                disabled={IS_DEMO_MODE || submitting || (!selectedZip && !folderSummary)}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-lime-400 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-lime-300 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {submitting ? (
                  <Loader2 className="h-4 w-4 motion-safe:animate-spin" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                )}
                {submitting ? "Scanning..." : "Run static code scan"}
              </button>

              {submitting && (
                <div
                  role="status"
                  aria-live="polite"
                  className="space-y-2 rounded-lg border border-lime-400/30 bg-[#0A0E14] p-3.5"
                >
                  <div className="flex items-center justify-between font-mono text-xs text-lime-200">
                    <span>{SCAN_STAGES[stageIdx]}</span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div className="h-full w-1/3 rounded-full bg-lime-400 motion-safe:animate-scan-sweep" />
                  </div>
                </div>
              )}
            </form>
          )}

          {tab === "github" && (
            <form onSubmit={handleGithubSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="github-repo-url"
                  className="mb-1.5 block text-xs font-medium text-slate-200"
                >
                  Public GitHub repository URL
                </label>
                <input
                  id="github-repo-url"
                  type="url"
                  required
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  placeholder="https://github.com/owner/repository"
                  className="w-full rounded-lg border border-slate-700 bg-[#0A0E14] px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder-slate-400 focus:border-lime-400"
                />
                <p className="mt-1.5 text-xs text-slate-400">
                  Public HTTPS repos only. Shallow-cloned with git hooks disabled and deleted immediately after scanning.
                </p>
              </div>
              <button
                type="submit"
                disabled={IS_DEMO_MODE || submitting || !repoUrl.trim()}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-lime-400 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-lime-300 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {submitting ? (
                  <Loader2 className="h-4 w-4 motion-safe:animate-spin" aria-hidden="true" />
                ) : (
                  <Github className="h-4 w-4" aria-hidden="true" />
                )}
                {submitting ? "Cloning & scanning..." : "Scan public repository"}
              </button>

              {submitting && (
                <div
                  role="status"
                  aria-live="polite"
                  className="space-y-2 rounded-lg border border-lime-400/30 bg-[#0A0E14] p-3.5"
                >
                  <div className="flex items-center justify-between font-mono text-xs">
                    <span className="truncate text-lime-200">
                      {realProgress ? realProgress.stage : "Starting scan..."}
                    </span>
                    <span className="ml-3 shrink-0 font-semibold tabular-nums text-lime-300">
                      {realProgress ? `${realProgress.percent}%` : "0%"}
                    </span>
                  </div>
                  <div
                    role="progressbar"
                    aria-valuemin={0}
                    aria-valuemax={100}
                    aria-valuenow={realProgress?.percent ?? 0}
                    className="h-2 w-full overflow-hidden rounded-full bg-slate-800"
                  >
                    <div
                      className="h-full rounded-full bg-lime-400 motion-safe:transition-[width] motion-safe:duration-500"
                      style={{ width: `${Math.max(2, realProgress?.percent ?? 0)}%` }}
                    />
                  </div>
                  {realProgress && (
                    <p className="font-mono text-[11px] text-slate-400 tabular-nums">
                      Step {realProgress.completed_steps} of {realProgress.total_steps} completed (real check progress)
                    </p>
                  )}
                </div>
              )}
            </form>
          )}

          {tab === "live" && (
            <form onSubmit={handleLiveSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="live-scan-url"
                  className="mb-1.5 block text-xs font-medium text-slate-200"
                >
                  Verified live application URL
                </label>
                <input
                  id="live-scan-url"
                  type="url"
                  required
                  value={liveUrl}
                  onChange={(e) => setLiveUrl(e.target.value)}
                  placeholder="https://app.example.com"
                  className="w-full rounded-lg border border-slate-700 bg-[#0A0E14] px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder-slate-400 focus:border-lime-400"
                />
                <p className="mt-1.5 text-xs text-slate-400">
                  Non-destructive checks only (`/.env`, `/.git/HEAD`, CORS, security headers, same-origin
                  JS bundle secrets). Private/internal IPs are blocked on every redirect.{" "}
                  <Link href="/verify" className="text-lime-300 underline hover:text-lime-200">
                    Verify domain ownership first
                  </Link>
                  .
                </p>
              </div>
              <button
                type="submit"
                disabled={IS_DEMO_MODE || submitting || !liveUrl.trim()}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-lime-400 px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-lime-300 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {submitting ? (
                  <Loader2 className="h-4 w-4 motion-safe:animate-spin" aria-hidden="true" />
                ) : (
                  <Globe className="h-4 w-4" aria-hidden="true" />
                )}
                {submitting ? "Running live checks..." : "Run non-destructive live scan"}
              </button>
            </form>
          )}
        </div>

        <aside className="space-y-4">
          <div className="rounded-xl border border-borderSubtle bg-panel p-5">
            <h2 className="mb-3 flex items-center gap-2 font-display text-sm font-semibold text-slate-100">
              <Database className="h-4 w-4 text-lime-400" aria-hidden="true" />
              Scanner Engine Status
            </h2>
            {health ? (
              <div className="space-y-3 text-xs">
                <div className="space-y-2">
                  {Object.entries(health.tools).map(([tool, installed]) => (
                    <div key={tool} className="flex items-center justify-between">
                      <span className="font-mono text-slate-200">{tool}</span>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${
                          installed
                            ? "border-lime-400/35 bg-lime-400/10 text-lime-200"
                            : "border-amber-400/40 bg-amber-500/10 text-amber-200"
                        }`}
                      >
                        {installed ? "installed" : "missing"}
                      </span>
                    </div>
                  ))}
                </div>
                <div className="border-t border-slate-800 pt-3 text-slate-300">
                  <div>
                    DB engine:{" "}
                    <span className="font-mono font-semibold text-slate-100">
                      {health.database.engine}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                    {health.database.note}
                  </p>
                </div>
                <div className="border-t border-slate-800 pt-3 text-[11px] text-slate-400">
                  Private to this browser via an HttpOnly session cookie. Scans auto-delete after 7 days.
                </div>
              </div>
            ) : (
              <p className="text-xs text-amber-200">
                Backend unreachable at 127.0.0.1:8000. Start FastAPI to run scans.
              </p>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
