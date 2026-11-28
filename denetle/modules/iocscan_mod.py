"""Log'larda tehdit göstergesi (IOC) taraması."""

from __future__ import annotations

import ipaddress
import re
import time
from pathlib import Path
from typing import Iterable, List, Set

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv",
             ".pytest_cache", "Library", ".Trash"}
LOG_EXT = {".log", ".txt", ".json", ".jsonl", ".csv", ".evtx"}
MAX_BYTES = 5 * 1024 * 1024


@register
class IocscanModule(Module):
    name = "iocscan"
    title = "Log'larda tehdit göstergesi"
    needs = "ioc"

    def run(self, ctx: AuditContext) -> ModuleResult:
        if not ctx.ioc_file:
            r = self.result([])
            r.skipped = "IOC listesi yok (--ioc gerekli)"
            return r
        iocs = _load_iocs(ctx.ioc_file)
        if not iocs:
            r = self.result([])
            r.skipped = "IOC listesi boş"
            return r
        t0 = time.time()
        hits: List[Finding] = []
        root = Path(ctx.target)
        for p in _log_files(root, ctx.max_files):
            hits.extend(_scan(p, iocs))
            if len(hits) >= 200:
                break
        ms = int((time.time() - t0) * 1000)
        return self.result(hits, ms)


def _load_iocs(path: str) -> Set[str]:
    out: Set[str] = set()
    try:
        for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.split("#", 1)[0].strip().lower()
            if line:
                out.add(line)
    except OSError:
        pass
    return out


def _log_files(root: Path, limit: int):
    n = 0
    for p in root.rglob("*"):
        if n >= limit:
            return
        if p.is_dir():
            if p.name in SKIP_DIRS:
                continue
            continue
        if p.suffix.lower() not in LOG_EXT:
            continue
        try:
            if p.stat().st_size > MAX_BYTES:
                continue
        except OSError:
            continue
        n += 1
        yield p


def _scan(path: Path, iocs: Set[str]) -> List[Finding]:
    out: List[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    low = text.lower()

    # hızlı ön filtre: hiçbir gösterge metinde geçmiyor mu?
    quick = any(i in low for i in iocs)
    if not quick:
        return out

    seen = set()
    for ip in set(IP_RE.findall(text)):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue   # 198.51.100.777 gibi geçersiz → atla
        if ip.lower() in iocs and ip not in seen:
            seen.add(ip)
            out.append(_hit(path, "ip", ip))
    for h in set(SHA256_RE.findall(text)):
        if h.lower() in iocs and h not in seen:
            seen.add(h)
            out.append(_hit(path, "sha256", h))
    for d in set(DOMAIN_RE.findall(text)):
        dl = d.lower()
        if dl in iocs and dl not in seen:
            seen.add(dl)
            out.append(_hit(path, "domain", dl))
    return out


def _hit(path: Path, kind: str, value: str) -> Finding:
    return finding(
        "iocscan", "ioc_match", "high",
        "Log'da tehdit göstergesi: %s" % value,
        detail="%s türünde bilinen kötü gösterge %s dosyasında bulundu." % (kind, path.name),
        fix="Kaynağı incele, bağlantıyı engelle, dosyayı karantinaya al",
        target=str(path), kind=kind, value=value,
    )
