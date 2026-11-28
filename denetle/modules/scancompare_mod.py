"""İki nmap taramasını karşılaştır — yalnızca farkı gösterir."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Dict, List, Set

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

# nmap -oN çıktısında: "22/tcp   open  ssh     OpenSSH 9.6"
PORT_RE = re.compile(r"^(\d{1,5})/(tcp|udp)\s+(\w+)\s+(\S+)?\s?(.*)$")


@register
class ScancompareModule(Module):
    name = "scancompare"
    title = "Port değişimi (nmap karşılaştırma)"
    needs = "nmap"

    def run(self, ctx: AuditContext) -> ModuleResult:
        if not (ctx.nmap_before and ctx.nmap_after):
            r = self.result([])
            r.skipped = "iki nmap çıktısı yok (--nmap-before / --nmap-after)"
            return r
        t0 = time.time()
        try:
            before = parse_nmap(ctx.nmap_before)
            after = parse_nmap(ctx.nmap_after)
        except OSError as exc:
            r = self.result([])
            r.error = "nmap dosyası okunamadı: %s" % exc
            return r
        findings: List[Finding] = []
        opened = set(after) - set(before)
        closed = set(before) - set(after)
        for port in sorted(opened, key=_port_num):
            svc = after[port]
            sev = "high" if _risky(svc) else "medium"
            findings.append(finding(
                "scancompare", "port_opened", sev,
                "Yeni açılan port: %s (%s)" % (port, svc.get("service", "?")),
                detail="Bu port önceki taramada kapalıydı. Yeni açılan servis "
                       "saldırı yüzeyini büyütür.",
                fix="Gerekmiyorsa servisi kapat: firewall / systemctl disable",
                target=port, service=svc.get("service"), product=svc.get("product"),
            ))
        for port in sorted(closed, key=_port_num):
            findings.append(finding(
                "scancompare", "port_closed", "info",
                "Kapanan port: %s" % port,
                detail="Önceki taramada açıktı, şimdi kapalı.",
                fix="", target=port,
            ))
        ms = int((time.time() - t0) * 1000)
        return self.result(findings, ms)


def _port_num(item: str) -> int:
    try:
        return int(item.split("/")[0])
    except (ValueError, IndexError):
        return 99999


def _risky(info: Dict[str, str]) -> bool:
    svc = (info.get("service") or "").lower()
    return svc in {"mysql", "redis", "rdp", "ms-wbt-server", "smb", "telnet",
                   "ftp", "mongodb", "postgresql", "elasticsearch"}


def parse_nmap(path: str) -> Dict[str, Dict[str, str]]:
    """Basit nmap -oN/normal çıktısını port sözlüğüne çevirir."""
    out: Dict[str, Dict[str, str]] = {}
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        m = PORT_RE.match(line.strip())
        if not m:
            continue
        port, proto, state, service, rest = m.groups()
        if state != "open":
            continue
        key = "%s/%s" % (port, proto)
        out[key] = {"service": service or "", "product": (rest or "").strip()}
    return out
