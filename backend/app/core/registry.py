from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal


CheckMode = Literal["code", "live"]
CheckStatus = Literal["ran", "partial", "not_checked", "not_run", "error"]
Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]


@dataclass
class ScanContext:
    mode: Literal["zip", "github", "live"]
    target_path: Path | None = None
    target_url: str | None = None
    scan_id: str | None = None


@dataclass
class FindingDraft:
    check_id: str
    title: str
    severity: Severity
    confidence: Confidence
    tool_used: str
    location: str
    explanation: str
    suggested_fix: str
    ai_prompt: str
    fingerprint: str
    code_snippet: str | None = None
    metadata: dict = field(default_factory=dict)


@dataclass
class CheckResult:
    check_id: str
    check_name: str
    status: CheckStatus
    tool_used: str
    note: str = ""
    findings: list[FindingDraft] = field(default_factory=list)
    files_analysed: int | None = None


class CheckBase(ABC):
    id: str
    name: str
    mode: CheckMode
    description: str

    @abstractmethod
    def run(self, context: ScanContext) -> CheckResult:
        raise NotImplementedError


class CheckRegistry:
    def __init__(self) -> None:
        self._checks: dict[str, CheckBase] = {}

    def register(self, check: CheckBase) -> None:
        self._checks[check.id] = check

    def get_for_mode(self, mode: CheckMode) -> list[CheckBase]:
        return [c for c in self._checks.values() if c.mode == mode]

    def all_checks(self) -> list[CheckBase]:
        return list(self._checks.values())
