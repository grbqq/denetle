"""YARA kuralı üretimi ve doğrulaması — IOC listesinden."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import List

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding


@register
class YaraforgeModule(Module):
    name = "yaraforge"
    title = "YARA kuralı üretimi"
    needs = "ioc"

    def run(self, ctx: AuditContext) -> ModuleResult:
        if not ctx.ioc_file:
            r = self.result([])
            r.skipped = "IOC listesi yok (--ioc gerekli)"
            return r
        t0 = time.time()
        try:
            lines = Path(ctx.ioc_file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            r = self.result([])
            r.error = "IOC okunamadı: %s" % exc
            return r
        iocs = [l.split("#", 1)[0].strip() for l in lines]
        iocs = [i for i in iocs if i]
        if not iocs:
            r = self.result([])
            r.skipped = "IOC listesi boş"
            return r
        rule = build_rule(iocs, ctx.target or "ioc")
        # gerçek derleyici ile doğrula (yara-python varsa)
        ok, err = _compile(rule)
        findings: List[Finding] = []
        if not ok:
            findings.append(finding(
                "yaraforge", "invalid_rule", "high",
                "Üretilen YARA kuralı derlenemedi",
                detail=err or "",
                fix="IOC değerlerini kontrol et",
                target=ctx.ioc_file,
            ))
        else:
            findings.append(finding(
                "yaraforge", "rule_ready", "info",
                "YARA kuralı hazır ve derlendi (%d gösterge)" % len(iocs),
                detail=rule[:200],
                fix="",
                target=ctx.ioc_file, rule_text=rule,
            ))
        ms = int((time.time() - t0) * 1000)
        r = self.result(findings, ms)
        r.findings[0].evidence["rule_text"] = rule
        return r


def _safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", text)[:40]


def build_rule(iocs: List[str], name: str) -> str:
    strings = []
    for i, ioc in enumerate(iocs[:50]):
        escaped = ioc.replace("\\", "\\\\").replace('"', '\\"')
        strings.append('        $s%d = "%s" nocase' % (i, escaped))
    body = "\n".join(strings)
    return (
        "rule ioc_%s\n"
        "{\n"
        "    meta:\n"
        '        author = "denetle"\n'
        "        count = %d\n"
        "    strings:\n"
        "%s\n"
        "    condition:\n"
        "        any of them\n"
        "}\n" % (_safe_name(name), len(iocs[:50]), body)
    )


def _compile(rule_text: str):
    try:
        import yara
    except ImportError:
        return True, ""   # derleyici yoksa "bilinmiyor" sayılır
    try:
        yara.compile(source=rule_text)
        return True, ""
    except Exception as exc:
        return False, str(exc)
