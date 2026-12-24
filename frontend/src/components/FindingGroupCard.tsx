"use client";

import { useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Copy,
  Check,
  EyeOff,
  RotateCcw,
  AlertTriangle,
  Layers,
} from "lucide-react";
import type { Finding } from "@/lib/types";

const SEVERITY_STYLE: Record<string, string> = {
  critical: "border-rose-400/50 bg-rose-500/15 text-rose-200",
  high: "border-orange-400/50 bg-orange-500/15 text-orange-200",
  medium: "border-amber-400/45 bg-amber-500/15 text-amber-200",
  low: "border-sky-400/45 bg-sky-500/15 text-sky-200",
  info: "border-slate-600 bg-slate-800 text-slate-200",
};

const CONFIDENCE_STYLE: Record<string, string> = {
  high: "border-slate-600 bg-slate-800/90 text-slate-200",
  medium: "border-amber-400/35 bg-amber-500/10 text-amber-200",
  low: "border-slate-700 bg-slate-900 text-slate-300",
};

export interface FindingGroup {
  key: string;
  ruleId: string;
  file: string;
  checkId: string;
  severity: string;
  title: string;
  items: Finding[];
}

interface Props {
  group: FindingGroup;
  forceExpanded?: boolean | null;
  onDismiss: (findingId: string, reason: string) => Promise<void>;
  onDismissBulk: (findingIds: string[], reason: string) => Promise<void>;
  onRestore: (findingId: string) => Promise<void>;
}

function FindingRow({
  finding,
  onDismiss,
  onRestore,
}: {
  finding: Finding;
  onDismiss: (findingId: string, reason: string) => Promise<void>;
  onRestore: (findingId: string) => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const [dismissOpen, setDismissOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  const isUnverified = Boolean(finding.metadata?.unverified);
  const nonSecretReason =
    typeof finding.metadata?.likely_non_secret_reason === "string"
      ? finding.metadata.likely_non_secret_reason
      : null;

  async function handleCopy() {
    await navigator.clipboard.writeText(finding.ai_prompt);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  async function handleDismissSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (reason.trim().length < 3) return;
    setBusy(true);
    try {
      await onDismiss(finding.id, reason.trim());
      setDismissOpen(false);
      setReason("");
    } finally {
      setBusy(false);
    }
  }

  async function handleRestore() {
    setBusy(true);
    try {
      await onRestore(finding.id);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className={`rounded-lg border transition ${
        finding.dismissed
          ? "border-slate-800 bg-slate-900/50 opacity-85"
          : "border-borderSubtle bg-[#0A0E14] hover:border-slate-600"
      }`}
    >
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-slate-800/30"
      >
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          {open ? (
            <ChevronDown className="h-4 w-4 shrink-0 text-lime-400" aria-hidden="true" />
          ) : (
            <ChevronRight className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
          )}
          <span
            className={`rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold uppercase ${
              SEVERITY_STYLE[finding.severity] || SEVERITY_STYLE.info
            }`}
          >
            {finding.severity}
          </span>
          <span
            className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${
              CONFIDENCE_STYLE[finding.confidence] || CONFIDENCE_STYLE.low
            }`}
          >
            {finding.confidence} conf
          </span>
          {isUnverified && (
            <span className="inline-flex items-center gap-1 rounded border border-amber-400/40 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[11px] text-amber-200">
              <AlertTriangle className="h-3 w-3" aria-hidden="true" />
              Unverified
            </span>
          )}
          {finding.dismissed && (
            <span className="inline-flex items-center gap-1 rounded border border-slate-600 bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-200">
              <EyeOff className="h-3 w-3" aria-hidden="true" />
              Dismissed
            </span>
          )}
          <span className="truncate font-mono text-xs text-slate-200">{finding.location}</span>
          {finding.dismissed && finding.dismissal_reason && (
            <span className="truncate text-xs text-slate-400">
              — {finding.dismissal_reason}
            </span>
          )}
        </div>
        <span className="shrink-0 font-mono text-[11px] text-slate-400">{finding.tool_used}</span>
      </button>

      {open && (
        <div className="space-y-4 border-t border-borderSubtle px-4 py-4 text-sm">
          <div>
            <p className="font-display text-base font-semibold text-slate-50">{finding.title}</p>
            {nonSecretReason && (
              <p className="mt-1 text-xs text-amber-200">{nonSecretReason}</p>
            )}
            {finding.dismissed && finding.dismissal_reason && (
              <div className="mt-2 rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-200">
                <span className="font-medium text-slate-100">False positive reason: </span>
                <span>{finding.dismissal_reason}</span>
              </div>
            )}
          </div>

          {finding.code_snippet && (
            <div>
              <div className="mb-1.5 font-mono text-[11px] font-medium uppercase tracking-wider text-slate-400">
                Masked snippet (untrusted data · plain text)
              </div>
              <pre
                data-testid="finding-snippet"
                className="overflow-x-auto whitespace-pre-wrap break-all rounded-md border border-slate-800 bg-[#05070A] p-3.5 font-mono text-xs text-slate-100"
              >
                <code>{finding.code_snippet}</code>
              </pre>
            </div>
          )}

          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-md border border-slate-800/80 bg-[#07090D] p-3.5">
              <div className="mb-1 font-mono text-[11px] font-medium uppercase tracking-wider text-slate-400">
                Plain-English Explanation
              </div>
              <p className="whitespace-pre-wrap text-slate-200">{finding.explanation}</p>
            </div>
            <div className="rounded-md border border-slate-800/80 bg-[#07090D] p-3.5">
              <div className="mb-1 font-mono text-[11px] font-medium uppercase tracking-wider text-lime-300">
                Suggested Fix
              </div>
              <p className="whitespace-pre-wrap text-slate-200">{finding.suggested_fix}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-3">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 rounded-md border border-lime-400/50 bg-lime-400/10 px-3 py-1.5 text-xs font-medium text-lime-200 transition hover:bg-lime-400/20"
            >
              {copied ? (
                <Check className="h-3.5 w-3.5 text-lime-300" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              {copied ? "Copied AI prompt" : "Copy AI fix prompt"}
            </button>

            {finding.dismissed ? (
              <button
                type="button"
                disabled={busy}
                onClick={handleRestore}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-600 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:bg-slate-700 disabled:opacity-50"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Restore finding
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setDismissOpen((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-panel px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-slate-500 hover:bg-slate-800"
              >
                <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                Mark as false positive
              </button>
            )}
          </div>

          {dismissOpen && !finding.dismissed && (
            <form
              onSubmit={handleDismissSubmit}
              className="flex flex-col gap-2 rounded-md border border-slate-700 bg-panel p-3 sm:flex-row"
            >
              <label htmlFor={`dismiss-${finding.id}`} className="sr-only">
                False positive reason
              </label>
              <input
                id={`dismiss-${finding.id}`}
                type="text"
                required
                minLength={3}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Reason (e.g., Public key / test fixture / non-secret prose)"
                className="flex-1 rounded border border-slate-700 bg-[#05070A] px-3 py-1.5 text-xs text-slate-100 placeholder-slate-400 focus:border-lime-400"
              />
              <button
                type="submit"
                disabled={busy || reason.trim().length < 3}
                className="rounded border border-amber-400/50 bg-amber-400/15 px-3 py-1.5 text-xs font-medium text-amber-200 transition hover:bg-amber-400/25 disabled:opacity-50"
              >
                Save dismissal
              </button>
            </form>
          )}
        </div>
      )}
    </div>
  );
}

export function FindingGroupCard({ group, forceExpanded, onDismiss, onDismissBulk, onRestore }: Props) {
  const isMulti = group.items.length > 1;
  const [expanded, setExpanded] = useState(!isMulti);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkReason, setBulkReason] = useState("");
  const [bulkBusy, setBulkBusy] = useState(false);

  const isOpen = forceExpanded === null || forceExpanded === undefined ? expanded : forceExpanded;
  const fixPreview = group.items[0]?.suggested_fix.replace(/\s+/g, " ").trim() ?? "";
  const activeIds = group.items.filter((i) => !i.dismissed).map((i) => i.id);

  async function handleBulkSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (bulkReason.trim().length < 3 || activeIds.length === 0) return;
    setBulkBusy(true);
    try {
      await onDismissBulk(activeIds, bulkReason.trim());
      setBulkOpen(false);
      setBulkReason("");
    } finally {
      setBulkBusy(false);
    }
  }

  if (!isMulti) {
    return (
      <FindingRow finding={group.items[0]} onDismiss={onDismiss} onRestore={onRestore} />
    );
  }

  return (
    <div className="overflow-hidden rounded-xl border border-borderSubtle bg-panel">
      <button
        type="button"
        aria-expanded={isOpen}
        onClick={() => setExpanded((v) => !v)}
        className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-slate-800/40"
      >
        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            {isOpen ? (
              <ChevronDown className="h-4 w-4 shrink-0 text-lime-400" aria-hidden="true" />
            ) : (
              <ChevronRight className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
            )}
            <span className="inline-flex items-center gap-1 rounded border border-lime-400/40 bg-lime-400/10 px-2 py-0.5 font-mono text-xs font-semibold text-lime-200">
              <Layers className="h-3 w-3" aria-hidden="true" />
              {group.items.length}×
            </span>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                SEVERITY_STYLE[group.severity] || SEVERITY_STYLE.info
              }`}
            >
              {group.severity}
            </span>
            <span className="truncate font-mono text-xs text-slate-100">{group.file}</span>
            <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
              {group.ruleId}
            </span>
          </div>
          {!isOpen && fixPreview && (
            <p className="truncate pl-6 text-xs text-slate-400">
              <span className="font-medium text-lime-300/90">Fix: </span>
              {fixPreview}
            </p>
          )}
        </div>
        <span className="shrink-0 text-xs text-slate-300">
          {isOpen ? "Collapse group" : "Expand group"}
        </span>
      </button>

      {isOpen && (
        <div className="space-y-2 border-t border-borderSubtle bg-[#07090D] p-3">
          {activeIds.length > 1 && (
            <div className="flex flex-col gap-2 pb-1">
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={() => setBulkOpen((v) => !v)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-panel px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:border-amber-400/50 hover:text-amber-200"
                >
                  <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                  Dismiss all {activeIds.length} in group
                </button>
              </div>
              {bulkOpen && (
                <form
                  onSubmit={handleBulkSubmit}
                  className="flex flex-col gap-2 rounded-md border border-slate-700 bg-panel p-2.5 sm:flex-row"
                >
                  <input
                    type="text"
                    required
                    minLength={3}
                    value={bulkReason}
                    onChange={(e) => setBulkReason(e.target.value)}
                    placeholder="Reason for dismissing all findings in this group"
                    className="flex-1 rounded border border-slate-700 bg-[#05070A] px-3 py-1.5 text-xs text-slate-100 placeholder-slate-400 focus:border-lime-400"
                  />
                  <button
                    type="submit"
                    disabled={bulkBusy || bulkReason.trim().length < 3}
                    className="rounded border border-amber-400/50 bg-amber-400/15 px-3 py-1.5 text-xs font-medium text-amber-200 transition hover:bg-amber-400/25 disabled:opacity-50"
                  >
                    Dismiss {activeIds.length}
                  </button>
                </form>
              )}
            </div>
          )}
          {group.items.map((item) => (
            <FindingRow key={item.id} finding={item} onDismiss={onDismiss} onRestore={onRestore} />
          ))}
        </div>
      )}
    </div>
  );
}
