"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  CheckCircle2,
  Copy,
  Check,
  Globe,
  Loader2,
  RefreshCw,
  ShieldCheck,
  AlertCircle,
  Sparkles,
  ExternalLink,
  ChevronDown,
} from "lucide-react";
import { IS_DEMO_MODE, checkVerificationApi, fetchVerifications, startVerificationApi } from "@/lib/api";
import type { DomainVerification } from "@/lib/types";

const FREE_HOST_SUFFIXES = [
  ".vercel.app",
  ".netlify.app",
  ".onrender.com",
  ".github.io",
  ".pages.dev",
  ".railway.app",
  ".fly.dev",
];

function isFreeHostingSubdomain(raw: string): boolean {
  const cleaned = raw.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
  return FREE_HOST_SUFFIXES.some((s) => cleaned.endsWith(s));
}

function buildAiHelperPrompt(rec: DomainVerification): string {
  if (rec.method === "well_known") {
    return `Create the file public/.well-known/vibebreaker-verify.txt containing exactly:\n${rec.token}\n\nMake sure my middleware doesn't block /.well-known/ paths, then commit and push so my hosting provider redeploys it.`;
  }
  return `Help me add a DNS TXT record on ${rec.domain} with value:\nvibebreaker-verify=${rec.token}`;
}

export default function VerifyDomainPage() {
  const [domain, setDomain] = useState("");
  const [method, setMethod] = useState<"dns_txt" | "well_known">("well_known");
  const [records, setRecords] = useState<DomainVerification[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    fetchVerifications()
      .then(setRecords)
      .catch(() => setRecords([]))
      .finally(() => setLoading(false));
  }, []);

  const suggestsWellKnown = isFreeHostingSubdomain(domain) && method === "dns_txt";

  async function handleStart(e: React.FormEvent) {
    e.preventDefault();
    if (!domain.trim()) return;
    setStarting(true);
    setFeedback(null);
    try {
      const rec = await startVerificationApi(domain.trim(), method);
      setRecords((prev) => [rec, ...prev]);
      setDomain("");
      setFeedback({ ok: true, text: `Token ready for ${rec.domain}. Follow the 3 quick steps below, then click Verify now.` });
    } catch (err) {
      setFeedback({ ok: false, text: err instanceof Error ? err.message : "Could not start verification." });
    } finally {
      setStarting(false);
    }
  }

  async function handleCheck(id: string) {
    setBusyId(id);
    setFeedback(null);
    try {
      const res = await checkVerificationApi(id);
      setRecords((prev) => prev.map((r) => (r.id === id ? res.verification : r)));
      setFeedback({ ok: res.verification.verified, text: res.message });
    } catch (err) {
      setFeedback({ ok: false, text: err instanceof Error ? err.message : "Verification check failed." });
    } finally {
      setBusyId(null);
    }
  }

  async function handleCopy(key: string, value: string) {
    await navigator.clipboard.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link href="/" className="inline-flex items-center gap-1.5 text-sm text-slate-300 hover:text-lime-300">
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Back to New Scan
        </Link>
        <span className="font-mono text-xs text-slate-400">Private to this browser · Expires in 7 days</span>
      </div>

      <section className="space-y-2.5">
        <h1 className="font-display text-3xl font-bold tracking-tight text-slate-50">
          Verify Domain Ownership
        </h1>
        <p className="max-w-2xl text-sm text-slate-300">
          Just prove you own the site before we run a live scan. We only read public pages and never
          change or break your data.
        </p>

        <details className="group max-w-2xl rounded-lg border border-slate-800 bg-[#0A0E14] text-xs text-slate-300">
          <summary className="flex cursor-pointer list-none items-center justify-between px-3.5 py-2 font-medium text-slate-200 hover:text-lime-300">
            <span>Why do I need this? (technical details)</span>
            <ChevronDown className="h-3.5 w-3.5 transition group-open:rotate-180" aria-hidden="true" />
          </summary>
          <div className="space-y-1.5 border-t border-slate-800 px-3.5 py-2.5 text-slate-400">
            <p>
              VibeBreaker blocks live scans against sites you don&apos;t control to prevent abuse.
              Every request uses non-destructive <code className="font-mono text-slate-200">GET</code> checks
              with DNS-rebinding-safe IP pinning on every redirect (private and internal IPs are blocked).
            </p>
            <p>
              Verification is tied to your private <code className="font-mono text-slate-200">HttpOnly</code>{" "}
              browser session cookie and auto-expires after 7 days.
            </p>
          </div>
        </details>
      </section>

      {feedback && (
        <div
          role="alert"
          className={`space-y-1.5 rounded-lg border p-3.5 text-sm ${
            feedback.ok
              ? "border-lime-400/40 bg-lime-400/10 text-lime-200"
              : "border-rose-400/40 bg-rose-500/10 text-rose-200"
          }`}
        >
          <div className="flex items-start gap-2">
            {feedback.ok ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            ) : (
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            )}
            <span>{feedback.text}</span>
          </div>
          {!feedback.ok && feedback.text.includes("404") && (
            <p className="pl-6 text-xs text-rose-200/80">
              Tip: HTTP 404 usually means the file isn&apos;t live on your host yet. Open your hosting
              dashboard (e.g. Vercel → <strong>Deployments</strong>) and make sure the latest commit is
              deployed, then click <strong>Verify now</strong> again.
            </p>
          )}
        </div>
      )}

      <form
        onSubmit={handleStart}
        className={`space-y-4 rounded-xl border border-borderSubtle bg-panel p-5 sm:p-6 ${
          IS_DEMO_MODE ? "opacity-60" : ""
        }`}
      >
        {IS_DEMO_MODE && (
          <div className="rounded-lg border border-amber-400/40 bg-amber-500/10 p-3 text-xs text-amber-100">
            Domain verification and live URL scanning are disabled in demo mode. Run VibeBreaker locally to
            verify and scan your own domain.
          </div>
        )}
        <div className="grid gap-4 md:grid-cols-3">
          <div className="md:col-span-2">
            <label htmlFor="verify-domain" className="mb-1.5 block text-xs font-medium text-slate-200">
              Domain name
            </label>
            <input
              id="verify-domain"
              type="text"
              required
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="my-app.vercel.app or app.example.com"
              className="w-full rounded-lg border border-slate-700 bg-[#0A0E14] px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder-slate-400 focus:border-lime-400"
            />
          </div>
          <div>
            <label htmlFor="verify-method" className="mb-1.5 block text-xs font-medium text-slate-200">
              Proof method
            </label>
            <select
              id="verify-method"
              value={method}
              onChange={(e) => setMethod(e.target.value as "dns_txt" | "well_known")}
              className="w-full rounded-lg border border-slate-700 bg-[#0A0E14] px-3 py-2.5 text-sm text-slate-100 focus:border-lime-400"
            >
              <option value="well_known">Upload a small file (Best for Vercel / Netlify)</option>
              <option value="dns_txt">DNS TXT record (Custom domains only)</option>
            </select>
          </div>
        </div>

        {suggestsWellKnown && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-400/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
            <span>
              Free hosting subdomains like <code className="font-mono">.vercel.app</code> don&apos;t allow
              DNS TXT records. Use the small file method instead.
            </span>
            <button
              type="button"
              onClick={() => setMethod("well_known")}
              className="rounded border border-amber-300/50 bg-amber-400/15 px-2.5 py-1 font-medium text-amber-100 hover:bg-amber-400/25"
            >
              Switch to file method
            </button>
          </div>
        )}

        <button
          type="submit"
          disabled={IS_DEMO_MODE || starting || !domain.trim()}
          className="inline-flex items-center gap-2 rounded-lg bg-lime-400 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-lime-300 disabled:opacity-50"
        >
          {starting ? <Loader2 className="h-4 w-4 motion-safe:animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
          Generate verification token
        </button>
      </form>

      <section className="space-y-3">
        <h2 className="font-display text-lg font-semibold text-slate-100">Your Domains</h2>
        {loading ? (
          <div className="flex items-center gap-2 rounded-xl border border-borderSubtle bg-panel p-6 text-sm text-slate-300">
            <Loader2 className="h-4 w-4 motion-safe:animate-spin" />
            Loading verification records...
          </div>
        ) : records.length === 0 ? (
          <div className="rounded-xl border border-borderSubtle bg-panel p-8 text-center text-sm text-slate-400">
            No domains added yet for this browser session.
          </div>
        ) : (
          records.map((rec) => {
            const copyValue =
              rec.method === "dns_txt" ? `vibebreaker-verify=${rec.token}` : rec.token;
            const wellKnownUrl = `https://${rec.domain}/.well-known/vibebreaker-verify.txt`;
            const aiPrompt = buildAiHelperPrompt(rec);
            return (
              <div
                key={rec.id}
                className="space-y-3 rounded-xl border border-borderSubtle bg-panel p-4 sm:p-5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Globe className="h-4 w-4 text-lime-400" aria-hidden="true" />
                    <span className="font-mono text-sm font-semibold text-slate-100">{rec.domain}</span>
                    <span className="rounded border border-slate-700 bg-[#07090D] px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                      {rec.method === "dns_txt" ? "DNS TXT" : "/.well-known/"}
                    </span>
                  </div>
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${
                      rec.verified
                        ? "border-lime-400/40 bg-lime-400/10 text-lime-200"
                        : "border-amber-400/40 bg-amber-500/10 text-amber-200"
                    }`}
                  >
                    {rec.verified ? "Verified" : "Pending"}
                  </span>
                </div>

                {rec.verified ? (
                  <p className="text-sm text-lime-200">
                    All set! Go back to{" "}
                    <Link href="/" className="underline hover:text-lime-100">
                      New Scan → Live URL
                    </Link>{" "}
                    and scan <code className="font-mono">https://{rec.domain}</code>.
                  </p>
                ) : rec.method === "well_known" ? (
                  <ol className="list-inside list-decimal space-y-1 text-sm text-slate-200">
                    <li>
                      Create <code className="rounded bg-[#07090D] px-1.5 py-0.5 font-mono text-xs text-lime-300">public/.well-known/vibebreaker-verify.txt</code>{" "}
                      with the token below (or click <strong>Copy AI prompt</strong>).
                    </li>
                    <li>Push to GitHub / redeploy your site on Vercel or Netlify.</li>
                    <li>
                      Once{" "}
                      <a
                        href={wellKnownUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-lime-300 underline hover:text-lime-200"
                      >
                        this link
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>{" "}
                      shows the token, click <strong>Verify now</strong>.
                    </li>
                  </ol>
                ) : (
                  <ol className="list-inside list-decimal space-y-1 text-sm text-slate-200">
                    <li>Open your custom domain&apos;s DNS settings (Cloudflare, Namecheap, etc.).</li>
                    <li>
                      Add a <code className="font-mono text-xs text-lime-300">TXT</code> record with the value below.
                    </li>
                    <li>Wait a minute for DNS to update, then click <strong>Verify now</strong>.</li>
                  </ol>
                )}

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleCopy(`tok-${rec.id}`, copyValue)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-[#0A0E14] px-3 py-1.5 text-xs font-medium text-slate-100 hover:border-lime-400/50"
                  >
                    {copiedKey === `tok-${rec.id}` ? (
                      <Check className="h-3.5 w-3.5 text-lime-300" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {copiedKey === `tok-${rec.id}` ? "Copied token" : "Copy token"}
                  </button>

                  {!rec.verified && (
                    <>
                      <button
                        type="button"
                        onClick={() => handleCopy(`ai-${rec.id}`, aiPrompt)}
                        className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-[#0A0E14] px-3 py-1.5 text-xs font-medium text-slate-100 hover:border-lime-400/50"
                      >
                        {copiedKey === `ai-${rec.id}` ? (
                          <Check className="h-3.5 w-3.5 text-lime-300" />
                        ) : (
                          <Sparkles className="h-3.5 w-3.5 text-lime-300" />
                        )}
                        {copiedKey === `ai-${rec.id}` ? "Copied AI prompt" : "Copy AI prompt"}
                      </button>

                      <button
                        type="button"
                        disabled={busyId === rec.id}
                        onClick={() => handleCheck(rec.id)}
                        className="inline-flex items-center gap-1.5 rounded-md border border-lime-400/50 bg-lime-400/10 px-3 py-1.5 text-xs font-medium text-lime-200 hover:bg-lime-400/20 disabled:opacity-50"
                      >
                        {busyId === rec.id ? (
                          <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
                        ) : (
                          <RefreshCw className="h-3.5 w-3.5" />
                        )}
                        Verify now
                      </button>
                    </>
                  )}
                </div>

                <details className="group rounded-lg border border-slate-800 bg-[#0A0E14] text-xs">
                  <summary className="flex cursor-pointer list-none items-center justify-between px-3 py-2 text-slate-300 hover:text-lime-300">
                    <span>Show technical details</span>
                    <ChevronDown className="h-3.5 w-3.5 transition group-open:rotate-180" aria-hidden="true" />
                  </summary>
                  <div className="space-y-1.5 border-t border-slate-800 px-3 py-2.5 font-mono text-[11px] text-slate-300">
                    <div className="break-all">{rec.instruction}</div>
                    <div className="text-slate-400">
                      Exact value: <span className="text-lime-300">{copyValue}</span>
                    </div>
                  </div>
                </details>
              </div>
            );
          })
        )}
      </section>
    </div>
  );
}
