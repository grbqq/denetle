"""Sır sızıntısı taraması — .env ve yapılandırma dosyalarında API anahtarı/parola."""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import List, Tuple

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

SECRET_PATTERNS: List[Tuple[str, re.Pattern, str, str]] = [
    ("aws_access_key",
     re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
     "high", "AWS erişim anahtarı"),
    ("aws_secret",
     re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"]([A-Za-z0-9/+=]{40})['\"]"),
     "critical", "AWS gizli anahtarı"),
    ("github_token",
     re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
     "critical", "GitHub erişim token'ı"),
    ("slack_token",
     re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
     "high", "Slack token'ı"),
    ("google_api",
     re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
     "high", "Google API anahtarı"),
    ("private_key",
     re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
     "critical", "Özel anahtar dosyası"),
    ("stripe_key",
     re.compile(r"\b(sk|rk)_(live|test)_[0-9A-Za-z]{20,}\b"),
     "critical", "Stripe gizli anahtarı"),
    ("openai_key",
     re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
     "high", "OpenAI API anahtarı"),
    ("password_assign",
     re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b\s*[=:]\s*"
                r"['\"]?([^\s'\"#]{8,})['\"]?"),
     "medium", "Atanmış parola/sır"),
]

CODE_EXT = {".py", ".js", ".ts", ".go", ".rb", ".java", ".c", ".cpp", ".rs",
            ".sh", ".php", ".cs", ".kt", ".swift", ".m", ".pl"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv",
             ".pytest_cache", "Library", ".Trash", "dist", "build"}

MAX_FILE_BYTES = 2 * 1024 * 1024


@register
class EnvguardModule(Module):
    name = "envguard"
    title = "Sır sızıntısı (.env / yapılandırma)"
    needs = "path"

    def run(self, ctx: AuditContext) -> ModuleResult:
        t0 = time.time()
        findings: List[Finding] = []
        root = Path(ctx.target)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                p = Path(dirpath) / name
                try:
                    if p.stat().st_size > MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                findings.extend(_scan_file(p))
                if len(findings) > 500:
                    break
            if len(findings) > 500:
                break
        ms = int((time.time() - t0) * 1000)
        return self.result(findings, ms)


def _scan_file(path: Path) -> List[Finding]:
    out: List[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    is_code = path.suffix.lower() in CODE_EXT
    lines = text.splitlines()
    seen = set()
    for i, line in enumerate(lines, 1):
        for rule, pat, sev, label in SECRET_PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            # kod dosyalarında generic parola kuralı çok gürültülü → atla
            if is_code and rule == "password_assign":
                continue
            # grubu yalnızca gizli DEĞERİ saran kurallarda kullan
            if rule in ("aws_secret", "password_assign") and m.lastindex:
                value = m.group(m.lastindex)
            else:
                value = m.group(0)
            # aşırı kısa / örnek değerleri atla
            if len(value) < 8 or value.lower() in {"password", "changeme", "example"}:
                continue
            key = (rule, value[:8])
            if key in seen:
                continue
            seen.add(key)
            out.append(finding(
                "envguard", rule, sev,
                "%s: %s" % (label, path.name),
                detail="Satır %d'de sır benzeri bir değer bulundu. "
                       "Bu dosya depoya girerse sır sızar." % i,
                fix="Değeri ortam değişkenine taşı ve depodan çıkar. "
                    "Sızdıysa anahtarı HEMEN iptal et.",
                target="%s:%d" % (path, i),
                match=value[:6] + "…" if len(value) > 6 else "…",
            ))
    return out
