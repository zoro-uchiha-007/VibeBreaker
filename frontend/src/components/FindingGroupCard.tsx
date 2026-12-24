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
  critical: "border-red-500/50 bg-red-500/15 text-red-300",
  high: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  medium: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  low: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  info: "border-slate-600 bg-slate-800 text-slate-300",
};

const CONFIDENCE_STYLE: Record<string, string> = {
  high: "border-slate-600 bg-slate-800 text-slate-200",
  medium: "border-amber-500/30 bg-amber-500/5 text-amber-200",
  low: "border-slate-700 bg-slate-900 text-slate-400",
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
  onDismiss: (findingId: string, reason: string) => Promise<void>;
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
      className={`rounded-lg border ${
        finding.dismissed
          ? "border-slate-800 bg-slate-900/40 opacity-80"
          : "border-borderSubtle bg-[#0d1420]"
      }`}
    >
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-slate-800/40"
      >
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          {open ? (
            <ChevronDown className="h-4 w-4 shrink-0 text-slate-400" />
          ) : (
            <ChevronRight className="h-4 w-4 shrink-0 text-slate-400" />
          )}
          <span
            className={`rounded border px-1.5 py-0.5 text-[11px] font-medium uppercase ${
              SEVERITY_STYLE[finding.severity] || SEVERITY_STYLE.info
            }`}
          >
            {finding.severity}
          </span>
          <span
            className={`rounded border px-1.5 py-0.5 text-[11px] ${
              CONFIDENCE_STYLE[finding.confidence] || CONFIDENCE_STYLE.low
            }`}
          >
            {finding.confidence} conf
          </span>
          {isUnverified && (
            <span className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[11px] text-amber-300">
              <AlertTriangle className="h-3 w-3" />
              Unverified
            </span>
          )}
          {finding.dismissed && (
            <span className="inline-flex items-center gap-1 rounded border border-slate-600 bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-300">
              <EyeOff className="h-3 w-3" />
              Dismissed
            </span>
          )}
          <span className="truncate font-mono text-xs text-slate-300">{finding.location}</span>
          {finding.dismissed && finding.dismissal_reason && (
            <span className="truncate text-[11px] text-slate-400">
              — {finding.dismissal_reason}
            </span>
          )}
        </div>
        <span className="shrink-0 font-mono text-[11px] text-slate-500">{finding.tool_used}</span>
      </button>

      {open && (
        <div className="space-y-4 border-t border-borderSubtle px-4 py-4 text-sm">
          {/* Plain-text title & metadata */}
          <div>
            <p className="font-medium text-slate-100">{finding.title}</p>
            {nonSecretReason && (
              <p className="mt-1 text-xs text-amber-300">{nonSecretReason}</p>
            )}
            {finding.dismissed && finding.dismissal_reason && (
              <div className="mt-2 rounded border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-300">
                <span className="font-medium text-slate-200">False positive reason: </span>
                <span>{finding.dismissal_reason}</span>
              </div>
            )}
          </div>

          {/* All scanned snippets rendered strictly as plain text via JSX text node */}
          {finding.code_snippet && (
            <div>
              <div className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-400">
                Masked snippet (untrusted data, plain text)
              </div>
              <pre
                data-testid="finding-snippet"
                className="overflow-x-auto whitespace-pre-wrap break-all rounded-md border border-slate-800 bg-[#070a10] p-3 font-mono text-xs text-slate-200"
              >
                <code>{finding.code_snippet}</code>
              </pre>
            </div>
          )}

          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <div className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-400">
                Plain-English Explanation
              </div>
              <p className="whitespace-pre-wrap text-slate-300">{finding.explanation}</p>
            </div>
            <div>
              <div className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-400">
                Suggested Fix
              </div>
              <p className="whitespace-pre-wrap text-slate-300">{finding.suggested_fix}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-3">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 transition hover:bg-slate-700"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-sky-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? "Copied AI prompt" : "Copy AI fix prompt"}
            </button>

            {finding.dismissed ? (
              <button
                type="button"
                disabled={busy}
                onClick={handleRestore}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Restore finding
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setDismissOpen((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
              >
                <EyeOff className="h-3.5 w-3.5" />
                Mark as false positive
              </button>
            )}
          </div>

          {dismissOpen && !finding.dismissed && (
            <form
              onSubmit={handleDismissSubmit}
              className="flex flex-col gap-2 rounded-md border border-slate-700 bg-slate-900 p-3 sm:flex-row"
            >
              <input
                type="text"
                required
                minLength={3}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Reason (e.g., Public key / test fixture / non-secret prose)"
                className="flex-1 rounded border border-slate-700 bg-[#070a10] px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={busy || reason.trim().length < 3}
                className="rounded bg-amber-500/20 px-3 py-1.5 text-xs font-medium text-amber-200 border border-amber-500/40 hover:bg-amber-500/30 disabled:opacity-50"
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

export function FindingGroupCard({ group, onDismiss, onRestore }: Props) {
  const isMulti = group.items.length > 1;
  const [expanded, setExpanded] = useState(!isMulti);

  if (!isMulti) {
    return (
      <FindingRow finding={group.items[0]} onDismiss={onDismiss} onRestore={onRestore} />
    );
  }

  return (
    <div className="overflow-hidden rounded-xl border border-borderSubtle bg-panel">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-slate-800/40"
      >
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          {expanded ? (
            <ChevronDown className="h-4 w-4 shrink-0 text-slate-400" />
          ) : (
            <ChevronRight className="h-4 w-4 shrink-0 text-slate-400" />
          )}
          <span className="inline-flex items-center gap-1 rounded border border-slate-600 bg-slate-800 px-2 py-0.5 text-xs font-medium text-slate-200">
            <Layers className="h-3 w-3 text-amber-400" />
            {group.items.length}×
          </span>
          <span
            className={`rounded border px-1.5 py-0.5 text-[11px] font-medium uppercase ${
              SEVERITY_STYLE[group.severity] || SEVERITY_STYLE.info
            }`}
          >
            {group.severity}
          </span>
          <span className="truncate font-mono text-xs text-slate-200">{group.file}</span>
          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-400">
            {group.ruleId}
          </span>
        </div>
        <span className="shrink-0 text-xs text-slate-400">
          {expanded ? "Collapse group" : "Expand group"}
        </span>
      </button>

      {expanded && (
        <div className="space-y-2 border-t border-borderSubtle bg-[#090d14] p-3">
          {group.items.map((item) => (
            <FindingRow key={item.id} finding={item} onDismiss={onDismiss} onRestore={onRestore} />
          ))}
        </div>
      )}
    </div>
  );
}
