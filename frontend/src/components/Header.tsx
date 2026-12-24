"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ShieldAlert, History, PlusCircle, Lock } from "lucide-react";

export function Header() {
  const pathname = usePathname();

  function handleNewScanClick() {
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("vibebreaker:reset-scan"));
    }
  }

  const onHome = pathname === "/";
  const onHistory = pathname?.startsWith("/scans");

  return (
    <header className="sticky top-0 z-30 border-b border-borderSubtle bg-[#07090D]/90 backdrop-blur-md">
      <div className="mx-auto flex min-h-14 max-w-6xl flex-wrap items-center justify-between gap-2 px-3 py-2 sm:px-4">
        <div className="flex items-center gap-3 sm:gap-6">
          <Link
            href="/"
            onClick={handleNewScanClick}
            className="flex items-center gap-2 rounded-md font-display font-bold tracking-tight text-slate-50"
          >
            <span className="flex h-7 w-7 items-center justify-center rounded-md border border-lime-400/50 bg-lime-400/15 text-lime-300">
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="text-sm sm:text-base">
              Vibe<span className="text-lime-400">Breaker</span>
            </span>
          </Link>
          <nav aria-label="Primary" className="flex items-center gap-1 text-xs sm:text-sm">
            <Link
              href="/"
              onClick={handleNewScanClick}
              aria-current={onHome ? "page" : undefined}
              className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 font-medium transition ${
                onHome
                  ? "border-lime-400/40 bg-lime-400/10 text-lime-300"
                  : "border-transparent text-slate-300 hover:bg-slate-800/80 hover:text-slate-50"
              }`}
            >
              <PlusCircle className="h-3.5 w-3.5" aria-hidden="true" />
              New Scan
            </Link>
            <Link
              href="/scans"
              aria-current={onHistory ? "page" : undefined}
              className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 font-medium transition ${
                onHistory
                  ? "border-lime-400/40 bg-lime-400/10 text-lime-300"
                  : "border-transparent text-slate-300 hover:bg-slate-800/80 hover:text-slate-50"
              }`}
            >
              <History className="h-3.5 w-3.5" aria-hidden="true" />
              History
            </Link>
          </nav>
        </div>

        <span
          title="Bound to 127.0.0.1 with private per-browser session cookies. Do not deploy publicly without full authentication."
          className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-slate-700 bg-panel px-2.5 py-1 font-mono text-[11px] text-slate-300"
        >
          <Lock className="h-3 w-3 text-lime-400" aria-hidden="true" />
          <span className="hidden sm:inline">Localhost only · Private</span>
          <span className="sm:hidden">Local</span>
        </span>
      </div>
    </header>
  );
}
