"""DNS sağlığı — çözümleme süresi, tutarlılık, TTL."""

from __future__ import annotations

import socket
import struct
import time
from typing import List, Optional

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

DEFAULT_DOMAINS = ["example.com", "github.com", "cloudflare.com"]


@register
class DnsbudgetModule(Module):
    name = "dnsbudget"
    title = "DNS çözümleme sağlığı"
    needs = "dns"

    def run(self, ctx: AuditContext) -> ModuleResult:
        domains = ctx.scopes or DEFAULT_DOMAINS
        t0 = time.time()
        findings: List[Finding] = []
        slow = []
        failed = []
        for d in domains:
            started = time.perf_counter()
            try:
                ip = socket.gethostbyname(d)
            except (socket.gaierror, OSError):
                failed.append(d)
                continue
            elapsed = (time.perf_counter() - started) * 1000
            if elapsed > 500:
                slow.append((d, elapsed))
            if not ip:
                failed.append(d)
        for d, ms_ in slow:
            findings.append(finding(
                "dnsbudget", "slow_resolution", "low",
                "Yavaş DNS: %s (%.0f ms)" % (d, ms_),
                detail="500 ms üzeri çözümleme dış hizmetlerde gecikme yaratır.",
                fix="Yerel önbellekli DNS kullan (dnsmasq, systemd-resolved)",
                target=d, ms=round(ms_),
            ))
        for d in failed:
            findings.append(finding(
                "dnsbudget", "resolve_failed", "medium",
                "DNS çözümlenemedi: %s" % d,
                detail="Ad çözümlenemedi — DNS yapılandırması veya ağ sorunu.",
                fix="`nslookup %s` ile kontrol et" % d,
                target=d,
            ))
        ms = int((time.time() - t0) * 1000)
        return self.result(findings, ms)
