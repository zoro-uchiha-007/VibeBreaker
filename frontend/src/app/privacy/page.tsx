import Link from "next/link";
import { ArrowLeft, Shield } from "lucide-react";

export default function PrivacyPage() {
  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <Link href="/" className="inline-flex items-center gap-1.5 text-sm text-slate-300 hover:text-lime-300">
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        Back to VibeBreaker
      </Link>

      <section className="space-y-2">
        <div className="inline-flex items-center gap-2 rounded-full border border-lime-400/30 bg-lime-400/10 px-3 py-1 font-mono text-[11px] uppercase tracking-wider text-lime-300">
          <Shield className="h-3 w-3" aria-hidden="true" />
          Privacy Policy
        </div>
        <h1 className="font-display text-3xl font-bold tracking-tight text-slate-50">
          What VibeBreaker uploads, stores &amp; deletes
        </h1>
        <p className="text-sm text-slate-300">
          Last updated: December 2026. Plain-English summary of how your code and scan data are handled.
        </p>
      </section>

      <div className="space-y-4 rounded-xl border border-borderSubtle bg-panel p-6 text-sm leading-relaxed text-slate-200">
        <section className="rounded-lg border border-amber-400/35 bg-amber-500/10 p-3.5 text-amber-100">
          <h2 className="font-display text-sm font-semibold text-amber-200">Demo mode notice</h2>
          <p className="mt-1 text-xs leading-relaxed text-amber-100/90">
            When running in hosted demo mode (<code className="font-mono">NEXT_PUBLIC_DEMO_MODE=true</code>),
            there is <strong>no backend, database, or file upload</strong>. You are viewing static sample scan
            reports generated from the bundled <code className="font-mono">demo-app/vulnerable</code> and{" "}
            <code className="font-mono">demo-app/fixed</code> apps. Any findings you dismiss in the demo are stored
            only in your browser&apos;s <code className="font-mono">localStorage</code> and never leave your device.
          </p>
        </section>

        <section className="space-y-1.5">
          <h2 className="font-display text-base font-semibold text-slate-50">1. What is uploaded (local / self-hosted mode)</h2>
          <p className="text-slate-300">
            When you upload a ZIP or folder, or submit a public GitHub URL, VibeBreaker places a temporary copy
            in an isolated directory solely to run static analysis (Gitleaks, OSV-Scanner, and Semgrep). Your code
            is <strong>never executed</strong>. Note that <code className="font-mono text-slate-100">.env</code>{" "}
            files included in an upload are scanned for secrets.
          </p>
        </section>

        <section className="space-y-1.5">
          <h2 className="font-display text-base font-semibold text-slate-50">2. What is stored</h2>
          <p className="text-slate-300">
            We store only the scan report (score, check coverage, masked finding snippets, and file/line locations)
            plus a <strong>SHA-256 hash</strong> of your random <code className="font-mono text-slate-100">HttpOnly</code>{" "}
            browser session cookie (<code className="font-mono text-slate-100">vb_session</code>) so nobody else can
            view your scans. On invite-only deployments, a SHA-256 hash of the invite token is also stored in an{" "}
            <code className="font-mono text-slate-100">HttpOnly</code> cookie (<code className="font-mono text-slate-100">vb_invite</code>).
            Raw secrets and invite codes are masked/redacted before storage, API responses, AI fix prompts, and logs.
            We do <strong>not</strong> require an account or email address.
          </p>
        </section>

        <section className="space-y-1.5">
          <h2 className="font-display text-base font-semibold text-slate-50">3. What is deleted (and when)</h2>
          <ul className="list-inside list-disc space-y-1 text-slate-300">
            <li>Uploaded ZIPs, folders, and cloned repositories are <strong>deleted immediately</strong> when the scan finishes (or fails).</li>
            <li>Scan reports, findings, and domain verification tokens are <strong>automatically deleted after 7 days</strong>.</li>
            <li>You can erase everything in your session immediately using <strong>Delete my history</strong> on the History page.</li>
          </ul>
        </section>

        <section className="space-y-1.5">
          <h2 className="font-display text-base font-semibold text-slate-50">4. External network lookups</h2>
          <p className="text-slate-300">
            Dependency checks may query public npm/PyPI registries and OSV vulnerability databases for package names
            and versions only (never your source code). Live scans only make non-destructive{" "}
            <code className="font-mono text-slate-100">GET</code> requests to domains you verified ownership of.
          </p>
        </section>
      </div>
    </div>
  );
}
