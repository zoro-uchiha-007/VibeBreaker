import type { Finding, ScanDetail } from "./types";

const SEVERITY_RANK: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export interface FixPlanItem {
  key: string;
  checkId: string;
  ruleId: string;
  title: string;
  severity: string;
  count: number;
  suggestedFix: string;
  sampleLocation: string;
}

export function buildFixPlan(findings: Finding[]): FixPlanItem[] {
  const active = findings.filter((f) => !f.dismissed);
  const map = new Map<string, FixPlanItem>();

  for (const f of active) {
    const ruleId = typeof f.metadata?.rule_id === "string" ? f.metadata.rule_id : f.check_id;
    const key = `${f.check_id}::${ruleId}`;
    const existing = map.get(key);
    if (existing) {
      existing.count += 1;
      if ((SEVERITY_RANK[f.severity] ?? 0) > (SEVERITY_RANK[existing.severity] ?? 0)) {
        existing.severity = f.severity;
        existing.suggestedFix = f.suggested_fix;
      }
    } else {
      map.set(key, {
        key,
        checkId: f.check_id,
        ruleId,
        title: f.title,
        severity: f.severity,
        count: 1,
        suggestedFix: f.suggested_fix,
        sampleLocation: f.location,
      });
    }
  }

  return Array.from(map.values()).sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    return b.count - a.count;
  });
}

export function buildFullFixPrompt(scan: ScanDetail, plan: FixPlanItem[]): string {
  const cov = scan.score_breakdown?.coverage;
  const incomplete = [
    ...(cov?.partial ?? []),
    ...(cov?.not_checked ?? []),
    ...(cov?.not_run ?? []),
    ...(cov?.error ?? []),
  ];
  const lines: string[] = [
    `Help me fix the security issues found by VibeBreaker in \`${scan.target_label}\`.`,
    `Score: ${scan.score ?? "N/A"}/100 (Original) · Active finding groups: ${plan.length}`,
  ];
  if (incomplete.length > 0) {
    lines.push(
      `⚠️ Incomplete coverage — these checks were partial, skipped, or errored: ${incomplete.join(", ")}. Do not assume this app is safe.`
    );
  }
  lines.push(
    "",
    "Please address these in priority order, without changing unrelated behavior or hardcoding any secrets:",
    ""
  );

  plan.slice(0, 10).forEach((item, idx) => {
    lines.push(
      `${idx + 1}. **[${item.severity.toUpperCase()}] ${item.title}** (${item.count}× — e.g. \`${item.sampleLocation}\`)`,
      `   Check: \`${item.checkId}\` · Suggested fix: ${item.suggestedFix.replace(/\s+/g, " ").trim()}`,
      ""
    );
  });

  lines.push(
    "After applying fixes:",
    "1. Rotate any credentials that may have been exposed.",
    "2. Add or update minimal tests proving each vulnerability is fixed.",
    "3. Confirm the app still builds and passes existing tests."
  );

  return lines.join("\n");
}

export function buildMarkdownReport(scan: ScanDetail, plan: FixPlanItem[]): string {
  const lines: string[] = [
    `# VibeBreaker Security Report`,
    "",
    `- **Target:** \`${scan.target_label}\``,
    `- **Mode:** ${scan.mode}`,
    `- **Files scanned:** ${scan.files_scanned ?? "N/A"}`,
    `- **Original score:** ${scan.score ?? "N/A"} / 100`,
  ];
  if (scan.dismissed_count > 0 && scan.adjusted_score !== null) {
    lines.push(`- **Adjusted score:** ${scan.adjusted_score} / 100 (${scan.dismissed_count} dismissed)`);
  }
  if (scan.score_label) {
    lines.push(`- **Coverage status:** ${scan.score_label}`);
  }
  const cov = scan.score_breakdown?.coverage;
  const incomplete = [
    ...(cov?.partial ?? []),
    ...(cov?.not_checked ?? []),
    ...(cov?.not_run ?? []),
    ...(cov?.error ?? []),
  ];
  if (incomplete.length > 0) {
    lines.push(
      "",
      `> **⚠️ INCOMPLETE COVERAGE:** The following checks were partial, not checked, not run, or errored: \`${incomplete.join("`, `")}\`. **Do not read this score as "all clear" or safe.**`
    );
  }
  lines.push(
    "",
    "> No app should ever be considered 100% secure based on automated checks alone. Review which checks ran, were partial, or were not checked.",
    "",
    "## Priority Fix Plan",
    ""
  );

  if (plan.length === 0) {
    lines.push("No active findings to fix in the checks that ran.");
  } else {
    plan.forEach((item, idx) => {
      lines.push(
        `### ${idx + 1}. [${item.severity.toUpperCase()}] ${item.title} (${item.count}×)`,
        `- **Check:** \`${item.checkId}\` (\`${item.ruleId}\`)`,
        `- **Example location:** \`${item.sampleLocation}\``,
        `- **Suggested fix:** ${item.suggestedFix}`,
        ""
      );
    });
  }

  lines.push("## Check Coverage", "");
  for (const chk of [...(scan.checks_ran ?? []), ...(scan.checks_skipped ?? [])]) {
    lines.push(`- **${chk.check_name}**: \`${chk.status}\` (${chk.tool_used}) — ${chk.note}`);
  }

  return lines.join("\n");
}

export function downloadTextFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
