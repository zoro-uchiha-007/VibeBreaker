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
} from "lucide-react";
import { checkVerificationApi, fetchVerifications, startVerificationApi } from "@/lib/api";
import type { DomainVerification } from "@/lib/types";

export default function VerifyDomainPage() {
  const [domain, setDomain] = useState("");
  const [method, setMethod] = useState<"dns_txt" | "well_known">("dns_txt");
  const [records, setRecords] = useState<DomainVerification[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    fetchVerifications()
      .then(setRecords)
      .catch(() => setRecords([]))
      .finally(() => setLoading(false));
  }, []);

  async function handleStart(e: React.FormEvent) {
    e.preventDefault();
    if (!domain.trim()) return;
    setStarting(true);
    setFeedback(null);
    try {
      const rec = await startVerificationApi(domain.trim(), method);
      setRecords((prev) => [rec, ...prev]);
      setDomain("");
      setFeedback({ ok: true, text: `Challenge created for ${rec.domain}. Complete the step below and click Verify.` });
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

  async function handleCopy(id: string, value: string) {
    await navigator.clipboard.writeText(value);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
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

      <section className="space-y-2">
        <h1 className="font-display text-3xl font-bold tracking-tight text-slate-50">
          Verify Domain Ownership
        </h1>
        <p className="max-w-2xl text-sm text-slate-300">
          Live URL scans only run against domains you prove you control, using non-destructive checks
          with DNS-rebinding-safe IP pinning on every redirect.
        </p>
      </section>

      {feedback && (
        <div
          role="alert"
          className={`flex items-start gap-2 rounded-lg border p-3 text-sm ${
            feedback.ok
              ? "border-lime-400/40 bg-lime-400/10 text-lime-200"
              : "border-rose-400/40 bg-rose-500/10 text-rose-200"
          }`}
        >
          {feedback.ok ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          ) : (
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          )}
          <span>{feedback.text}</span>
        </div>
      )}

      <form
        onSubmit={handleStart}
        className="space-y-4 rounded-xl border border-borderSubtle bg-panel p-5 sm:p-6"
      >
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
              placeholder="app.example.com"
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
              <option value="dns_txt">DNS TXT record</option>
              <option value="well_known">/.well-known/ file</option>
            </select>
          </div>
        </div>
        <button
          type="submit"
          disabled={starting || !domain.trim()}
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
            return (
              <div
                key={rec.id}
                className="space-y-3 rounded-xl border border-borderSubtle bg-panel p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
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

                <p className="font-mono text-xs text-slate-300 break-all">{rec.instruction}</p>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleCopy(rec.id, copyValue)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-[#0A0E14] px-3 py-1.5 text-xs font-medium text-slate-100 hover:border-lime-400/50"
                  >
                    {copiedId === rec.id ? <Check className="h-3.5 w-3.5 text-lime-300" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedId === rec.id ? "Copied token" : "Copy token"}
                  </button>
                  {!rec.verified && (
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
                  )}
                </div>
              </div>
            );
          })
        )}
      </section>
    </div>
  );
}
