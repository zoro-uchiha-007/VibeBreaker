from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from app.core.prompts import build_ai_fix_prompt
from app.core.registry import CheckBase, CheckResult, FindingDraft, ScanContext
from app.core.semgrep_runner import run_semgrep_check


SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__"}
DB_RULE_NAMES = {"firestore.rules", "database.rules.json"}

CREATE_TABLE_RE = re.compile(
    r"(?im)^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_.\"`]+)"
)
ENABLE_RLS_RE = re.compile(
    r"(?im)ALTER\s+TABLE\s+([A-Za-z0-9_.\"`]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY"
)


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="ignore")).hexdigest()[:24]


def _normalize_table(name: str) -> str:
    cleaned = name.strip().strip('"`').lower()
    if "." in cleaned:
        cleaned = cleaned.split(".")[-1].strip('"`')
    return cleaned


class DatabaseRulesCheck(CheckBase):
    id = "database_rules"
    name = "Supabase RLS & Firebase Rules"
    mode = "code"
    description = "Checks Supabase SQL migrations for missing/permissive Row Level Security and Firebase rules for open access."

    def run(self, context: ScanContext) -> CheckResult:
        if not context.target_path or not context.target_path.exists():
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="not_run",
                tool_used="none",
                note="No target directory provided.",
            )

        sql_files: list[Path] = []
        rule_files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(context.target_path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                p = Path(dirpath) / name
                if p.suffix.lower() == ".sql":
                    sql_files.append(p)
                elif p.suffix.lower() == ".rules" or name in DB_RULE_NAMES:
                    rule_files.append(p)

        # Honest coverage: never report a pass when there are no DB rules or migrations to inspect
        if not sql_files and not rule_files:
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="not_checked",
                tool_used="none",
                note="No SQL migrations, Supabase schemas, or Firebase rules files found to inspect.",
            )

        sg_res = run_semgrep_check(
            check_id=self.id,
            check_name=self.name,
            rule_filename="database_rules.yml",
            target_path=context.target_path,
            default_severity="critical",
            default_confidence="high",
            explanation_fallback="Database access rules appear overly permissive.",
            fix_fallback="Restrict database rules to authenticated record owners.",
        )

        findings = list(sg_res.findings)

        # Gap check: CREATE TABLE statements without ENABLE ROW LEVEL SECURITY anywhere in SQL files
        if sql_files:
            all_rls_tables: set[str] = set()
            table_defs: list[tuple[str, str, int]] = []
            for sf in sql_files:
                try:
                    text = sf.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                rel = str(sf.resolve().relative_to(context.target_path.resolve())).replace("\\", "/")
                for m in ENABLE_RLS_RE.finditer(text):
                    all_rls_tables.add(_normalize_table(m.group(1)))
                for lineno, line in enumerate(text.splitlines(), start=1):
                    tm = CREATE_TABLE_RE.match(line)
                    if tm:
                        table_defs.append((_normalize_table(tm.group(1)), rel, lineno))

            seen_tables: set[str] = set()
            for tbl, rel, lineno in table_defs:
                if tbl in all_rls_tables or tbl in seen_tables:
                    continue
                seen_tables.add(tbl)
                loc = f"{rel}:{lineno}"
                title = f"SQL table missing Row Level Security: {tbl}"
                explanation = (
                    f"The table `{tbl}` is created without `ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;`. "
                    "In Supabase/PostgreSQL apps exposed via a public anon key, tables without RLS can be read or modified by anyone."
                )
                fix = (
                    f"Enable RLS with `ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;` and add user-scoped "
                    "SELECT/INSERT/UPDATE/DELETE policies using `auth.uid()`."
                )
                findings.append(
                    FindingDraft(
                        check_id=self.id,
                        title=title,
                        severity="high",
                        confidence="medium",
                        tool_used="sql-rls-gap-check",
                        location=loc,
                        code_snippet=f"CREATE TABLE {tbl} (...); -- missing ENABLE ROW LEVEL SECURITY",
                        explanation=explanation,
                        suggested_fix=fix,
                        ai_prompt=build_ai_fix_prompt(
                            title=title,
                            severity="high",
                            location=loc,
                            explanation=explanation,
                            suggested_fix=fix,
                            code_snippet=f"CREATE TABLE {tbl} (...);",
                        ),
                        fingerprint=_fingerprint(self.id, "missing_rls", rel, tbl),
                        metadata={"rule_id": "missing-rls", "table": tbl, "unverified": True},
                    )
                )

        if sg_res.status == "not_run":
            return CheckResult(
                check_id=self.id,
                check_name=self.name,
                status="partial",
                tool_used="sql-rls-gap-check",
                note=f"{sg_res.note} Only SQL missing-RLS gap check ran.",
                findings=findings,
                files_analysed=len(sql_files),
            )

        return CheckResult(
            check_id=self.id,
            check_name=self.name,
            status="ran" if sg_res.status in ("ran", "not_checked") else sg_res.status,
            tool_used="semgrep + sql-rls-gap-check",
            note=f"{sg_res.note} Inspected {len(sql_files)} SQL file(s) and {len(rule_files)} Firebase rules file(s).",
            findings=findings,
            files_analysed=len(sql_files) + len(rule_files),
        )
