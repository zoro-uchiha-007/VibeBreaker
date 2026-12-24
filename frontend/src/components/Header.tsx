"use client";

import Link from "next/link";
import { ShieldAlert, History, PlusCircle, Lock } from "lucide-react";

export function Header() {
  function handleNewScanClick() {
    if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("vibebreaker:reset-scan"));
    }
  }

  return (
    <header className="sticky top-0 z-30 border-b border-borderSubtle bg-[#0B0F17]/90 backdrop-blur">
      <div className="mx-auto flex min-h-14 max-w-6xl flex-wrap items-center justify-between gap-2 px-3 py-2 sm:px-4">
        <div className="flex items-center gap-3 sm:gap-6">
          <Link
            href="/"
            onClick={handleNewScanClick}
            className="flex items-center gap-2 font-semibold tracking-tight text-slate-100"
          >
            <span className="flex h-7 w-7 items-center justify-center rounded-md border border-amber-500/40 bg-amber-500/10 text-amber-400">
              <ShieldAlert className="h-4 w-4" />
            </span>
            <span className="text-sm sm:text-base">VibeBreaker</span>
          </Link>
          <nav className="flex items-center gap-1 text-xs sm:text-sm">
            <Link
              href="/"
              onClick={handleNewScanClick}
              className="flex items-center gap-1 rounded-md px-2 py-1.5 text-slate-300 transition hover:bg-slate-800 hover:text-slate-100 sm:gap-1.5 sm:px-3"
            >
              <PlusCircle className="h-3.5 w-3.5" />
              New Scan
            </Link>
            <Link
              href="/scans"
              className="flex items-center gap-1 rounded-md px-2 py-1.5 text-slate-300 transition hover:bg-slate-800 hover:text-slate-100 sm:gap-1.5 sm:px-3"
            >
              <History className="h-3.5 w-3.5" />
              History
            </Link>
          </nav>
        </div>

        <span
          title="Single-user mode bound to 127.0.0.1. Do not deploy publicly without authentication."
          className="inline-flex shrink-0 items-center gap-1 rounded-full border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-400 sm:px-2.5 sm:text-xs"
        >
          <Lock className="h-3 w-3 text-amber-400" />
          <span className="hidden sm:inline">Localhost only</span>
          <span className="sm:hidden">Local</span>
        </span>
      </div>
    </header>
  );
}
