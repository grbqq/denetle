"""Log/EVTX yapısal sağlığı — SIEM'e beslenmeye uygun mu?"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import List

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

LOG_EXT = {".jsonl", ".ndjson"}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".pytest_cache"}


@register
class LogsliceModule(Module):
    name = "logslice"
    title = "Log yapısı sağlığı"
    needs = "path"

    def run(self, ctx: AuditContext) -> ModuleResult:
        t0 = time.time()
        findings: List[Finding] = []
        root = Path(ctx.target)
        checked = 0
        for p in root.rglob("*"):
            if checked >= 3:
                break
            if p.is_dir() or p.suffix.lower() not in LOG_EXT:
                continue
            # yapılandırma/manifest dosyaları log değil
            if p.name.lower() in {"requirements.txt", "constraints.txt", "readme.txt",
                                  "license.txt", "notices.txt"}:
                continue
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            try:
                if p.stat().st_size > 20 * 1024 * 1024 or p.stat().st_size < 10:
                    continue
            except OSError:
                continue
            checked += 1
            findings.extend(_check(p))
        ms = int((time.time() - t0) * 1000)
        return self.result(findings, ms)


def _check(path: Path) -> List[Finding]:
    out: List[Finding] = []
    total = 0
    bad = 0
    with_time = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                total += 1
                if total > 5000:
                    break
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    bad += 1
                    continue
                if any(k in obj for k in ("timestamp", "ts", "time", "@timestamp", "UtcTime")):
                    with_time += 1
    except OSError:
        return out
    if total == 0:
        return out
    ratio = bad / total
    if ratio > 0.05:
        out.append(finding(
            "logslice", "parse_errors", "medium",
            "Log satırlarının %.0f%%'i bozuk: %s" % (ratio * 100, path.name),
            detail="SIEM'e beslenen satırların bir kısmı ayrıştırılamıyor.",
            fix="Logger'ın çıktı biçimini kontrol et; yapısal log (JSONL) kullan",
            target=str(path), bad=bad, total=total,
        ))
    if with_time / max(1, total - bad) < 0.5:
        out.append(finding(
            "logslice", "missing_time", "low",
            "Log satırlarının çoğunda zaman alanı yok: %s" % path.name,
            detail="Zaman damgası olmayan log SIEM'de korelasyona girmez.",
            fix="Log satırlarına ISO 8601 zaman alanı ekle",
            target=str(path), with_time=with_time, total=total,
        ))
    return out
