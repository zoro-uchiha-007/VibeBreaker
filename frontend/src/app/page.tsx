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
} from "lucide-react";
import { fetchHealth, submitGithubScan, uploadFolderScan, uploadZipScan } from "@/lib/api";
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
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthInfo | null>(null);

  useEffect(() => {
    fetchHealth()
      .then(setHealth)
      .catch(() => setHealth(null));
  }, []);

  useEffect(() => {
    function resetForm() {
      setTab("upload");
      setSelectedZip(null);
      setFolderSummary(null);
      setDragging(false);
      setRepoUrl("");
      setError(null);
      setSubmitting(false);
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
    try {
      const report = await submitGithubScan(repoUrl.trim());
      router.push(`/scans/${report.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "GitHub scan failed.");
    } finally {
      setSubmitting(false);
    }
  }

  const skippedList = folderSummary ? Object.entries(folderSummary.skippedByDir) : [];

  return (
    <div className="space-y-8">
      <section className="space-y-3">
        <h1 className="text-3xl font-semibold tracking-tight text-slate-100">
          Find vulnerabilities in your vibe-coded app
        </h1>
        <p className="max-w-2xl text-sm text-slate-400">
          Static-only analysis using Gitleaks, OSV-Scanner, and Semgrep. Your code is never executed,
          uploaded files and clones are deleted immediately after scanning, and discovered secrets are masked.
        </p>
      </section>

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2 rounded-xl border border-borderSubtle bg-panel p-6">
          <div className="mb-5 flex flex-wrap gap-2 border-b border-borderSubtle pb-4">
            <button
              type="button"
              onClick={() => {
                setTab("upload");
                setError(null);
              }}
              className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-sm font-medium transition ${
                tab === "upload"
                  ? "bg-slate-800 text-slate-100 border border-slate-600"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200 border border-transparent"
              }`}
            >
              <Upload className="h-4 w-4" />
              Upload ZIP or Folder
            </button>
            <button
              type="button"
              onClick={() => {
                setTab("github");
                setError(null);
              }}
              className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-sm font-medium transition ${
                tab === "github"
                  ? "bg-slate-800 text-slate-100 border border-slate-600"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200 border border-transparent"
              }`}
            >
              <Github className="h-4 w-4" />
              Public GitHub Repo
            </button>
            <button
              type="button"
              onClick={() => {
                setTab("live");
                setError(null);
              }}
              className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-sm font-medium transition ${
                tab === "live"
                  ? "bg-slate-800 text-slate-100 border border-slate-600"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200 border border-transparent"
              }`}
            >
              <Globe className="h-4 w-4" />
              Live URL
            </button>
          </div>

          {error && (
            <div className="mb-4 flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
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
                className={`flex flex-col items-center justify-center rounded-lg border border-dashed px-6 py-10 text-center transition ${
                  dragging
                    ? "border-sky-400 bg-sky-500/10"
                    : "border-slate-700 bg-[#0d1420] hover:border-slate-500"
                }`}
              >
                <Upload className="mb-3 h-7 w-7 text-slate-400" />
                <p className="text-sm font-medium text-slate-200">
                  Drag &amp; drop a .zip archive or project folder here
                </p>
                <p className="mt-1 text-xs text-slate-500">
                  Automatically skips node_modules, .git, and build output before uploading
                </p>

                <div className="mt-4 flex flex-wrap justify-center gap-2">
                  <button
                    type="button"
                    onClick={() => zipInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-700"
                  >
                    <Upload className="h-3.5 w-3.5" />
                    Choose ZIP
                  </button>
                  <button
                    type="button"
                    onClick={() => folderInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-700"
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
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
                <div className="rounded-lg border border-slate-700 bg-[#0d1420] p-3 text-xs text-slate-300">
                  Selected ZIP: <span className="font-mono text-slate-100">{selectedZip.name}</span>{" "}
                  ({formatBytes(selectedZip.size)})
                </div>
              )}

              {folderSummary && (
                <div className="space-y-2 rounded-lg border border-slate-700 bg-[#0d1420] p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-medium text-slate-100">
                      {folderSummary.folderName}/
                    </span>
                    <span className="text-slate-300">
                      {folderSummary.entries.length} files · {formatBytes(folderSummary.totalBytes)}
                    </span>
                  </div>
                  {skippedList.length > 0 && (
                    <p className="text-slate-400">
                      Skipped before upload:{" "}
                      {skippedList.map(([dir, cnt]) => `${dir} (${cnt})`).join(", ")}
                    </p>
                  )}
                  {folderSummary.envFileCount > 0 && (
                    <div className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/10 p-2 text-amber-200">
                      <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                      <span>
                        {folderSummary.envFileCount} <code>.env</code> file(s) included — uploaded
                        for secret scanning only, masked in results, and deleted immediately afterwards.
                      </span>
                    </div>
                  )}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting || (!selectedZip && !folderSummary)}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-medium text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
                {submitting ? "Scanning..." : "Run static code scan"}
              </button>
            </form>
          )}

          {tab === "github" && (
            <form onSubmit={handleGithubSubmit} className="space-y-4">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">
                  Public GitHub repository URL
                </label>
                <input
                  type="url"
                  required
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  placeholder="https://github.com/owner/repository"
                  className="w-full rounded-lg border border-slate-700 bg-[#0d1420] px-3 py-2.5 font-mono text-sm text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
                />
                <p className="mt-1.5 text-xs text-slate-500">
                  Public HTTPS repos only. Shallow-cloned with git hooks disabled and deleted immediately after scanning.
                </p>
              </div>
              <button
                type="submit"
                disabled={submitting || !repoUrl.trim()}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-medium text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Github className="h-4 w-4" />}
                {submitting ? "Cloning & scanning..." : "Scan public repository"}
              </button>
            </form>
          )}

          {tab === "live" && (
            <div className="rounded-lg border border-slate-700 bg-[#0d1420] p-5 text-sm text-slate-300">
              <p className="font-medium text-slate-100">Live URL scanning arrives in Phase 4</p>
              <p className="mt-1.5 text-xs text-slate-400">
                It will require domain ownership verification (DNS TXT record or{" "}
                <code className="rounded bg-slate-800 px-1 py-0.5 font-mono">/.well-known/</code> file),
                enforce IP-pinned SSRF protection on every redirect, run non-destructive header/CORS/exposure
                checks, and scan same-origin JS bundles for exposed secrets.
              </p>
            </div>
          )}
        </div>

        <aside className="space-y-4">
          <div className="rounded-xl border border-borderSubtle bg-panel p-5">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-medium text-slate-200">
              <Database className="h-4 w-4 text-slate-400" />
              Scanner Status
            </h2>
            {health ? (
              <div className="space-y-3 text-xs">
                <div className="space-y-1.5">
                  {Object.entries(health.tools).map(([tool, installed]) => (
                    <div key={tool} className="flex items-center justify-between">
                      <span className="font-mono text-slate-300">{tool}</span>
                      <span
                        className={`rounded border px-1.5 py-0.5 ${
                          installed
                            ? "border-sky-500/30 bg-sky-500/10 text-sky-300"
                            : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                        }`}
                      >
                        {installed ? "installed" : "missing"}
                      </span>
                    </div>
                  ))}
                </div>
                <div className="border-t border-slate-800 pt-2.5 text-slate-400">
                  <div>
                    DB engine:{" "}
                    <span className="font-mono text-slate-200">{health.database.engine}</span>
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-slate-500">
                    {health.database.note}
                  </p>
                </div>
              </div>
            ) : (
              <p className="text-xs text-amber-300">
                Backend unreachable at 127.0.0.1:8000. Start FastAPI to run scans.
              </p>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
