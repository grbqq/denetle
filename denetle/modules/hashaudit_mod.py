"""Dosya bütünlüğü — baseline ile karşılaştır."""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Dict, List

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv",
             ".pytest_cache", "Library", ".Trash"}
MAX_BYTES = 50 * 1024 * 1024


@register
class HashauditModule(Module):
    name = "hashaudit"
    title = "Dosya bütünlüğü"
    needs = "baseline"

    def run(self, ctx: AuditContext) -> ModuleResult:
        if not ctx.baseline:
            r = self.result([])
            r.skipped = "baseline yok (--baseline gerekli)"
            return r
        try:
            base = json.loads(Path(ctx.baseline).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            r = self.result([])
            r.error = "baseline okunamadı: %s" % exc
            return r
        t0 = time.time()
        expected: Dict[str, str] = base.get("files", {})
        current = build_manifest(ctx.target, ctx.max_files)
        # baseline dosyası kendini izlemesin
        for skip in (ctx.baseline, ctx.ioc_file):
            if skip:
                for d in (skip, os.path.abspath(skip)):
                    expected.pop(d, None)
                    current.pop(d, None)
        findings: List[Finding] = []

        for path, digest in expected.items():
            if path not in current:
                findings.append(finding(
                    "hashaudit", "missing", "medium",
                    "Dosya silinmiş: %s" % path,
                    detail="Baseline'da vardı, şimdi yok.",
                    fix="Dosyayı geri yükle veya baseline'ı güncelle",
                    target=path,
                ))
            elif current[path] != digest:
                findings.append(finding(
                    "hashaudit", "modified", "high",
                    "Dosya değişmiş: %s" % path,
                    detail="İçerik baseline'dan farklı — izinsiz değişiklik olabilir.",
                    fix="Değişikliği incele; beklenmiyorsa geri al",
                    target=path,
                    expected=digest[:16], actual=current[path][:16],
                ))
        for path in current:
            if path not in expected:
                findings.append(finding(
                    "hashaudit", "added", "medium",
                    "Yeni dosya: %s" % path,
                    detail="Baseline'da yoktu.",
                    fix="Beklenen mi? Değilse incele",
                    target=path,
                ))
        ms = int((time.time() - t0) * 1000)
        return self.result(findings, ms)


def build_manifest(root: str, limit: int = 20000) -> Dict[str, str]:
    out: Dict[str, str] = {}
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if n >= limit:
                return out
            p = os.path.join(dirpath, name)
            try:
                st = os.stat(p)
                if st.st_size > MAX_BYTES:
                    continue
                out[p] = sha256_of(p)
                n += 1
            except OSError:
                continue
    return out


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
