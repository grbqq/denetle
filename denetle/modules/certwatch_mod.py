"""TLS sertifika denetimi — geçerlilik süresi, alan adı, zincir."""

from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import List, Tuple

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

WARN_DAYS = 30


@register
class CertwatchModule(Module):
    name = "certwatch"
    title = "TLS sertifikası"
    needs = "web"

    def run(self, ctx: AuditContext) -> ModuleResult:
        url = ctx.web_url or ctx.target
        if not url.startswith("https://"):
            r = self.result([])
            r.skipped = "HTTPS değil"
            return r
        host = urlparse(url).hostname
        if not host:
            r = self.result([])
            r.skipped = "hostname yok"
            return r
        t0 = time.time()
        try:
            cert = _get_cert(host)
        except Exception as exc:
            r = self.result([])
            r.error = "TLS bağlantısı başarısız: %s" % exc
            return r
        findings = _checks(cert, host)
        ms = int((time.time() - t0) * 1000)
        return self.result(findings, ms)


def _get_cert(host: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            return cert


def _parse_date(value: str) -> datetime:
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def _checks(cert: dict, host: str) -> List[Finding]:
    out: List[Finding] = []
    if not cert:
        return out

    not_after = cert.get("notAfter")
    not_before = cert.get("notBefore")
    if not_after:
        exp = _parse_date(not_after)
        now = datetime.now(timezone.utc)
        days = (exp - now).days
        if days < 0:
            out.append(finding(
                "certwatch", "expired", "critical",
                "Sertifika süresi dolmuş (%d gün önce)" % abs(days),
                detail="Ziyaretçiler güvenlik uyarısı görür; trafik şifreli değildir.",
                fix="Sertifikayı yenile",
                target=host, expires=not_after,
            ))
        elif days < WARN_DAYS:
            out.append(finding(
                "certwatch", "expiring", "high",
                "Sertifika %d gün içinde doluyor" % days,
                detail="Otomatik yenileme kullan (certbot, ACME).",
                fix="Sertifikayı yenile",
                target=host, expires=not_after, days_left=days,
            ))

    if not_before:
        nb = _parse_date(not_before)
        if nb > datetime.now(timezone.utc):
            out.append(finding(
                "certwatch", "not_yet_valid", "high",
                "Sertifika henüz geçerli değil",
                detail="notBefore tarihi gelecekte.",
                fix="Sistem saatini ve sertifikayı kontrol et",
                target=host, not_before=not_before,
            ))

    # alan adı kapsaması
    san = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    if not san:
        out.append(finding(
            "certwatch", "no_san", "medium",
            "Sertifikada SubjectAltName (DNS) yok",
            detail="Modern tarayıcılar SAN olmayan sertifikayı reddeder.",
            fix="SAN içeren sertifika kullan",
            target=host,
        ))
    elif not _matches(host, san):
        out.append(finding(
            "certwatch", "hostname_mismatch", "critical",
            "Sertifika %s alan adını kapsamıyor" % host,
            detail="Sertifika şu adlar için geçerli: %s" % ", ".join(san[:5]),
            fix="Doğru alan adı için sertifika al",
            target=host, san=san[:10],
        ))

    # TLS sürümü
    return out


def _matches(host: str, names: List[str]) -> bool:
    host = host.lower()
    for name in names:
        n = name.lower()
        if n == host:
            return True
        if n.startswith("*."):
            base = n[2:]
            if host.endswith("." + base) and host.count(".") == base.count(".") + 1:
                return True
    return False
