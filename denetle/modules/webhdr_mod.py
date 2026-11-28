"""HTTP güvenlik başlığı denetimi."""

from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

UA = "denetle/0.1 (+security audit)"


@register
class WebhdrModule(Module):
    name = "webhdr"
    title = "HTTP güvenlik başlıkları"
    needs = "web"

    def run(self, ctx: AuditContext) -> ModuleResult:
        url = ctx.web_url or ""
        if not url.startswith(("http://", "https://")):
            r = self.result([])
            r.skipped = "web URL yok (--web https://... gerekli)"
            return r
        t0 = time.time()
        try:
            headers, final_url, status = _fetch(url)
        except Exception as exc:
            r = self.result([])
            r.error = "istek başarısız: %s" % exc
            return r
        findings = _checks(headers, final_url)
        ms = int((time.time() - t0) * 1000)
        return self.result(findings, ms)


def _fetch(url: str) -> Tuple[Dict[str, str], str, int]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
        hdrs: Dict[str, str] = {}
        for k, v in resp.getheaders():
            hdrs[k.lower()] = v
        return hdrs, resp.geturl(), resp.status


def _checks(h: Dict[str, str], url: str) -> List[Finding]:
    out: List[Finding] = []

    def has(name: str) -> bool:
        return name in h

    # HSTS
    if url.startswith("https"):
        if not has("strict-transport-security"):
            out.append(finding(
                "webhdr", "hsts_missing", "medium",
                "HSTS başlığı yok",
                detail="Strict-Transport-Security yok. İlk istek HTTP üzerinden "
                       "gidip araya giren saldırgan tarafından ele geçirilebilir.",
                fix="Strict-Transport-Security: max-age=31536000; includeSubDomains",
                target=url,
            ))
        else:
            v = h["strict-transport-security"]
            import re
            m = re.search(r"max-age\s*=\s*(\d+)", v)
            age = int(m.group(1)) if m else 0
            if age < 15552000:
                out.append(finding(
                    "webhdr", "hsts_short", "low",
                    "HSTS süresi kısa (%d sn)" % age,
                    detail="max-age 180 günden kısa; koruma süresi düşük.",
                    fix="max-age=31536000 ve includeSubDomains ekle",
                    target=url, current=v,
                ))

    # CSP
    if has("content-security-policy-report-only") and not has("content-security-policy"):
        out.append(finding(
            "webhdr", "csp_report_only", "low",
            "CSP yalnızca raporlama modunda",
            detail="Content-Security-Policy-Report-Only gönderiliyor — tarayıcı "
                   "ihlalleri ENGELLEMİYOR, sadece raporluyor. Zorlayıcı CSP "
                   "(Content-Security-Policy) eklenmeli.",
            fix="Report-Only'yi Content-Security-Policy'ye çevir (önce raporları izle)",
            target=url, current=h["content-security-policy-report-only"][:100],
        ))
    if not has("content-security-policy") and not has("content-security-policy-report-only"):
        out.append(finding(
            "webhdr", "csp_missing", "medium",
            "CSP başlığı yok",
            detail="Content-Security-Policy yok. XSS açığı olursa tarayıcı "
                   "hiçbir şeyi engellemez.",
            fix="En az: Content-Security-Policy: default-src 'self'",
            target=url,
        ))
    elif has("content-security-policy"):
        v = h["content-security-policy"].lower()
        # GitHub gibi çok katı CSP'lerde 'unsafe-inline' olmayabilir
        if v.strip() in ("default-src 'none'", "default-src 'self'"):
            pass  # katı ama geçerli
        elif "unsafe-inline" in v and "nonce-" not in v and "sha256-" not in v:
            out.append(finding(
                "webhdr", "csp_unsafe_inline", "low",
                "CSP 'unsafe-inline' içeriyor",
                detail="'unsafe-inline' script/style için satır içi kodu serbest "
                       "bırakır; XSS koruması zayıflar.",
                fix="script-src için nonce veya hash kullan",
                target=url, current=h["content-security-policy"][:120],
            ))

    # X-Frame-Options / CSP frame-ancestors
    csp = h.get("content-security-policy", "").lower()
    if not has("x-frame-options") and "frame-ancestors" not in csp:
        out.append(finding(
            "webhdr", "clickjacking", "medium",
            "Clickjacking koruması yok",
            detail="X-Frame-Options yok ve CSP'de frame-ancestors yok. "
                   "Site iframe içine alınıp kullanıcı tuzağa düşürülebilir.",
            fix="X-Frame-Options: DENY veya CSP frame-ancestors 'none'",
            target=url,
        ))

    if not has("x-content-type-options"):
        out.append(finding(
            "webhdr", "xcto_missing", "low",
            "X-Content-Type-Options yok",
            detail="Tarayıcı içerik türünü tahmin edebilir (MIME sniffing).",
            fix="X-Content-Type-Options: nosniff",
            target=url,
        ))

    if not has("referrer-policy"):
        out.append(finding(
            "webhdr", "referrer_missing", "low",
            "Referrer-Policy yok",
            detail="Dış sitelere tam URL sızabilir.",
            fix="Referrer-Policy: strict-origin-when-cross-origin",
            target=url,
        ))

    # sunucu sürümü sızıntısı
    server = h.get("server", "")
    if any(ch.isdigit() for ch in server):
        out.append(finding(
            "webhdr", "server_leak", "low",
            "Sunucu sürümü açığa çıkıyor: %s" % server,
            detail="Sürüm bilgisi saldırganın doğru istismarı seçmesini kolaylaştırır.",
            fix="Sunucu başlığında sürüm bilgisini kaldır",
            target=url, current=server,
        ))

    # çerez bayrakları
    pass
    return out
