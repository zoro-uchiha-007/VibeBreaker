"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { Upload, Github, Globe, ShieldCheck, AlertCircle, Loader2, Database } from "lucide-react";
import { fetchHealth, submitGithubScan, uploadZipScan } from "@/lib/api";
import type { HealthInfo } from "@/lib/types";

type Tab = "zip" | "github" | "live";

export default function HomePage() {
  const router = useRouter();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [tab, setTab] = useState<Tab>("zip");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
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
      setTab("zip");
      setSelectedFile(null);
      setRepoUrl("");
      setError(null);
      setSubmitting(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
    }
    window.addEventListener("vibebreaker:reset-scan", resetForm);
    return () => window.removeEventListener("vibebreaker:reset-scan", resetForm);
  }, []);

  async function handleZipSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedFile) {
      setError("Please select a .zip archive first.");
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const report = await uploadZipScan(selectedFile);
      router.push(`/scans/${report.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "ZIP scan failed.");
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

  return (
    <div className="space-y-8">
      <section className="space-y-3">
        <h1 className="text-3xl font-semibold tracking-tight text-slate-100">
          Find vulnerabilities in your vibe-coded app
        </h1>
        <p className="max-w-2xl text-sm text-slate-400">
          Static-only analysis using Gitleaks and OSV-Scanner. Your code is never executed, uploaded
          ZIPs and clones are deleted immediately after scanning, and discovered secrets are masked.
        </p>
      </section>

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2 rounded-xl border border-borderSubtle bg-panel p-6">
          <div className="mb-5 flex flex-wrap gap-2 border-b border-borderSubtle pb-4">
            <button
              type="button"
              onClick={() => {
                setTab("zip");
                setError(null);
              }}
              className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-sm font-medium transition ${
                tab === "zip"
                  ? "bg-slate-800 text-slate-100 border border-slate-600"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200 border border-transparent"
              }`}
            >
              <Upload className="h-4 w-4" />
              Upload ZIP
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

          {tab === "zip" && (
            <form onSubmit={handleZipSubmit} className="space-y-4">
              <div
                onClick={() => fileInputRef.current?.click()}
                className="flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed border-slate-700 bg-[#0d1420] px-6 py-10 text-center transition hover:border-slate-500"
              >
                <Upload className="mb-3 h-7 w-7 text-slate-400" />
                <p className="text-sm font-medium text-slate-200">
                  {selectedFile ? selectedFile.name : "Click to choose a .zip archive"}
                </p>
                <p className="mt-1 text-xs text-slate-500">
                  Max 50 MB compressed · Path traversal &amp; zip-bomb protected · Deleted after scan
                </p>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".zip,application/zip"
                  className="hidden"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                />
              </div>

              <button
                type="submit"
                disabled={submitting || !selectedFile}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-medium text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
                {submitting ? "Scanning archive..." : "Run static code scan"}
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
