import Link from "next/link";
import { ArrowLeft, AlertTriangle } from "lucide-react";

export default function TermsPage() {
  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <Link href="/" className="inline-flex items-center gap-1.5 text-sm text-slate-300 hover:text-lime-300">
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        Back to VibeBreaker
      </Link>

      <section className="space-y-2">
        <div className="inline-flex items-center gap-2 rounded-full border border-amber-400/35 bg-amber-500/10 px-3 py-1 font-mono text-[11px] uppercase tracking-wider text-amber-200">
          <AlertTriangle className="h-3 w-3" aria-hidden="true" />
          Terms of Use
        </div>
        <h1 className="font-display text-3xl font-bold tracking-tight text-slate-50">
          Simple rules for using VibeBreaker
        </h1>
        <p className="text-sm text-slate-300">
          Last updated: December 2026. Please read before scanning code or live websites.
        </p>
      </section>

      <div className="space-y-4 rounded-xl border border-borderSubtle bg-panel p-6 text-sm leading-relaxed text-slate-200">
        <section className="space-y-1.5">
          <h2 className="font-display text-base font-semibold text-slate-50">1. Only scan what you own</h2>
          <p className="text-slate-300">
            You may only upload source code, submit repositories, or run live scans against apps and domains you own
            or have explicit written permission to test. Live URL scans require ownership verification via a DNS TXT
            record or a <code className="font-mono text-slate-100">/.well-known/vibebreaker-verify.txt</code> file.
          </p>
        </section>

        <section className="space-y-1.5">
          <h2 className="font-display text-base font-semibold text-slate-50">2. Results do not prove an app is secure</h2>
          <p className="text-slate-300">
            A score of <strong>100</strong> or zero findings does <strong>not</strong> guarantee that your app is safe
            from attack. Automated static and non-destructive live checks can miss logic flaws, misconfigurations,
            unsupported languages, or capped/skipped files. Always review the coverage status beside every score.
          </p>
        </section>

        <section className="space-y-1.5">
          <h2 className="font-display text-base font-semibold text-slate-50">3. No warranty &amp; your responsibility</h2>
          <p className="text-slate-300">
            VibeBreaker is provided &quot;as is&quot; for educational and defensive security review. AI fix prompts
            are suggestions only — review every code change before deploying it to production. If VibeBreaker finds a
            leaked secret or private API key, revoke and rotate it with the provider immediately.
          </p>
        </section>

        <section className="space-y-1.5">
          <h2 className="font-display text-base font-semibold text-slate-50">4. Fair use &amp; abuse prevention</h2>
          <p className="text-slate-300">
            Requests are rate-limited per IP and per session, with upload size limits (25 MB ZIP / 100 MB extracted /
            5,000 files) and queue limits enforced to protect availability. Attempts to abuse the scanner, bypass SSRF
            protections, or scan unauthorized targets may be blocked. On invite-only instances, access requires a valid
            invite code and new scans may be paused at any time.
          </p>
        </section>
      </div>
    </div>
  );
}
