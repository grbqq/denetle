"""Normatif bulgu modeli — tüm modüller bu biçimi üretir.

Tek biçim sayesinde 13 farklı kontrol aynı raporda, aynı skorda, aynı
önceliklendirmeyle sunulur.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return {"critical": 30, "high": 15, "medium": 6, "low": 2, "info": 0}[self.value]

    @property
    def rank(self) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[self.value]


def to_severity(value: str) -> Severity:
    v = (value or "").strip().lower()
    mapping = {
        "crit": Severity.CRITICAL, "critical": Severity.CRITICAL,
        "high": Severity.HIGH, "med": Severity.MEDIUM, "medium": Severity.MEDIUM,
        "low": Severity.LOW, "info": Severity.INFO, "ok": Severity.INFO,
        "pass": Severity.INFO, "warn": Severity.LOW, "fail": Severity.HIGH,
    }
    return mapping.get(v, Severity.LOW)


@dataclass
class Finding:
    """Tek bir güvenlik bulgusu — modül bağımsız."""

    module: str
    rule: str
    severity: Severity
    title: str
    detail: str = ""
    fix: str = ""
    target: str = ""
    reference: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module": self.module, "rule": self.rule,
            "severity": self.severity.value,
            "title": self.title, "detail": self.detail,
            "fix": self.fix, "target": self.target,
            "reference": self.reference, "evidence": self.evidence,
        }

    def sort_key(self) -> tuple:
        return (self.severity.rank, self.module, self.rule)


@dataclass
class ModuleResult:
    """Bir modülün çalıştırma sonucu."""

    module: str
    ok: bool
    title: str = ""
    findings: List[Finding] = field(default_factory=list)
    skipped: str = ""          # neden çalıştırılmadı
    error: str = ""
    duration_ms: int = 0

    @property
    def status(self) -> str:
        if self.error:
            return "error"
        if self.skipped:
            return "skipped"
        return "ok"


@dataclass
class Report:
    """Tüm modüllerin birleşik raporu."""

    target: str
    modules: List[ModuleResult] = field(default_factory=list)
    generated_at: str = ""
    platform: str = ""

    @property
    def findings(self) -> List[Finding]:
        out: List[Finding] = []
        for m in self.modules:
            out.extend(m.findings)
        return out

    @property
    def score(self) -> int:
        """0-100 risk skoru. Bulgu yoksa 100."""
        penalty = 0
        for f in self.findings:
            penalty += f.severity.weight
        # azaltıcı: skor 0-100
        return max(0, 100 - min(100, penalty))

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 70:
            return "C"
        if s >= 60:
            return "D"
        if s >= 40:
            return "E"
        return "F"

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def top_findings(self, n: int = 10) -> List[Finding]:
        return sorted(self.findings, key=lambda f: f.sort_key())[:n]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "generated_at": self.generated_at,
            "platform": self.platform,
            "score": self.score,
            "grade": self.grade,
            "counts": {s.value: self.count(s) for s in Severity},
            "modules": [
                {
                    "module": m.module, "status": m.status,
                    "ok": m.ok, "findings": len(m.findings),
                    "skipped": m.skipped, "error": m.error,
                    "duration_ms": m.duration_ms,
                    "items": [f.to_dict() for f in m.findings],
                }
                for m in self.modules
            ],
        }
