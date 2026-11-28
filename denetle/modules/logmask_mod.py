"""Log'lardan hassas veri (kişisel veri, sır) tespiti ve temizliği."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import List

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

PATTERNS = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
     "low", "E-posta adresi"),
    ("tckn", re.compile(r"\b[1-9][0-9]{10}\b"), "high",
     "Olası TC kimlik numarası"),
    ("credit_card", re.compile(r"\b(?:\d[ -]*?){13,16}\b"), "critical",
     "Olası kredi kartı numarası"),
    ("ip_private", re.compile(r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.[\d.]+\b"),
     "info", "İç IP adresi"),
    ("bearer", re.compile(r"\bBearer\s+([A-Za-z0-9\-._~+/]{20,})"), "high",
     "Bearer token"),
]

LOG_EXT = {".log", ".txt", ".json", ".jsonl", ".csv"}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".pytest_cache"}


@register
class LogmaskModule(Module):
    name = "logmask"
    title = "Log'larda hassas veri"
    needs = "path"

    def run(self, ctx: AuditContext) -> ModuleResult:
        t0 = time.time()
        findings: List[Finding] = []
        root = Path(ctx.target)
        n = 0
        for p in root.rglob("*"):
            if n >= 200 or len(findings) >= 100:
                break
            if p.is_dir() or p.suffix.lower() not in LOG_EXT:
                continue
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            n += 1
            findings.extend(_scan(p, text))
        ms = int((time.time() - t0) * 1000)
        return self.result(findings, ms)


def _scan(path: Path, text: str) -> List[Finding]:
    out: List[Finding] = []
    for rule, pat, sev, label in PATTERNS:
        matches = pat.findall(text)
        if not matches:
            continue
        # kredi kartı için Luhn kontrolü
        if rule == "credit_card":
            from .logmask_luhn import luhn_ok
            clean = ["".join(ch for ch in m if ch.isdigit()) for m in matches]
            valid = [c for c in clean if luhn_ok(c)]
            if not valid:
                continue
            count = len(valid)
        else:
            count = len(matches)
        out.append(finding(
            "logmask", rule, sev,
            "%s: %s (%d eşleşme)" % (label, path.name, count),
            detail="Bu log paylaşılırsa kişisel veri/sır sızar.",
            fix="Paylaşmadan önce temizle: denetle --mask %s" % path,
            target=str(path), count=count,
        ))
    return out
