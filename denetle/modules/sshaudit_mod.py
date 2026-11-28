"""SSH sunucu yapılandırma denetimi — sshd_config."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

CANDIDATES = [
    "/etc/ssh/sshd_config",
    "/private/etc/ssh/sshd_config",
]

WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1"}
WEAK_CIPHERS = {"3des-cbc", "arcfour", "arcfour128", "arcfour256",
                "blowfish-cbc", "cast128-cbc", "aes128-cbc", "aes192-cbc",
                "aes256-cbc", "rijndael-cbc@lysator.liu.se"}
WEAK_MACS = {"hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-ripemd160",
             "umac-64@openssh.com"}


@register
class SshauditModule(Module):
    name = "sshaudit"
    title = "SSH sunucu yapılandırması"
    needs = "path"

    def run(self, ctx: AuditContext) -> ModuleResult:
        t0 = time.time()
        path = _find_config()
        if not path:
            r = self.result([], 0)
            r.skipped = "sshd_config bulunamadı"
            return r
        cfg = _parse(path)
        findings: List[Finding] = []
        findings += _checks(cfg, path)
        ms = int((time.time() - t0) * 1000)
        return self.result(findings, ms)


def _find_config() -> Optional[str]:
    for c in CANDIDATES:
        if os.path.isfile(c) and os.access(c, os.R_OK):
            return c
    return None


def _parse(path: str, depth: int = 0) -> Dict[str, str]:
    cfg: Dict[str, str] = {}
    if depth > 5:
        return cfg
    base = os.path.dirname(path)
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return cfg
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        key = parts[0].lower()
        val = parts[1].strip() if len(parts) > 1 else ""
        if key == "include" and val:
            import glob
            for pat in val.split():
                full = pat if os.path.isabs(pat) else os.path.join(base, pat)
                for f in sorted(glob.glob(full)):
                    cfg.update(_parse(f, depth + 1))
            continue
        if key == "match":
            break   # Match blokları ayrı değerlendirilir, atlanır
        cfg[key] = val
    return cfg


def _checks(cfg: Dict[str, str], path: str) -> List[Finding]:
    out: List[Finding] = []

    def get(key: str, default: str = "") -> str:
        return cfg.get(key, default).strip().lower()

    # root girişi
    if get("permitrootlogin", "yes") != "no":
        val = get("permitrootlogin", "yes")
        sev = "high" if val in ("yes", "") else "medium"
        out.append(finding(
            "sshaudit", "permit_root_login", sev,
            "root ile SSH girişine izin veriliyor",
            detail="PermitRootLogin = %s. Root girişi açık olunca brute-force "
                   "doğrudan en yetkili hesabı hedefler." % (val or "yes"),
            fix="sshd_config: PermitRootLogin no",
            target=path, current=val or "yes",
            reference="CIS 5.2.8",
        ))

    # parola ile giriş
    if get("passwordauthentication", "yes") != "no":
        out.append(finding(
            "sshaudit", "password_auth", "high",
            "Parola ile SSH girişi açık",
            detail="PasswordAuthentication açık. Parola tabanlı giriş, "
                   "brute-force ve parola sızıntısına karşı savunmasızdır.",
            fix="sshd_config: PasswordAuthentication no (önce anahtar kurulumu!)",
            target=path, current=get("passwordauthentication", "yes"),
            reference="CIS 5.2.10",
        ))

    if get("permitemptypasswords", "no") == "yes":
        out.append(finding(
            "sshaudit", "empty_passwords", "critical",
            "Boş parolaya izin veriliyor",
            detail="PermitEmptyPasswords yes — parolasız hesaplar giriş yapabilir.",
            fix="sshd_config: PermitEmptyPasswords no",
            target=path, reference="CIS 5.2.9",
        ))

    if get("pubkeyauthentication", "yes") != "yes":
        out.append(finding(
            "sshaudit", "pubkey_off", "low",
            "Açık anahtar ile giriş kapalı",
            detail="PubkeyAuthentication kapatılmış — güvenli giriş yolu elenmiş.",
            fix="sshd_config: PubkeyAuthentication yes",
            target=path,
        ))

    # zayıf algoritmalar
    for key, weak, label in (
        ("kexalgorithms", WEAK_KEX, "KEX"),
        ("ciphers", WEAK_CIPHERS, "şifreleme"),
        ("macs", WEAK_MACS, "MAC"),
    ):
        val = get(key)
        if not val:
            continue
        bad = [w for w in weak if w in val]
        if bad:
            out.append(finding(
                "sshaudit", "weak_%s" % key, "high",
                "Zayıf %s algoritması: %s" % (label, ", ".join(bad)),
                detail="Bu algoritmalar kırılmış/eski; saldırgan oturumu çözebilir.",
                fix="sshd_config: %s satırından %s kaldır" % (key, ", ".join(bad)),
                target=path, weak=bad,
            ))

    # auth denemeleri
    tries = get("maxauthtries", "6")
    try:
        n = int(tries)
        if n > 4:
            out.append(finding(
                "sshaudit", "max_auth_tries", "low",
                "Auth deneme sayısı yüksek (%d)" % n,
                detail="MaxAuthTries %d — brute-force için daha fazla deneme tanınıyor." % n,
                fix="sshd_config: MaxAuthTries 3",
                target=path, current=n, reference="CIS 5.2.5",
            ))
    except ValueError:
        pass

    if get("x11forwarding", "yes") == "yes":
        out.append(finding(
            "sshaudit", "x11_forwarding", "low",
            "X11 forwarding açık",
            detail="X11 forwarding gereksiz yüzey açar.",
            fix="sshd_config: X11Forwarding no",
            target=path,
        ))

    if get("allowagentforwarding", "yes") == "yes":
        out.append(finding(
            "sshaudit", "agent_forwarding", "low",
            "Agent forwarding açık",
            detail="Agent forwarding ile saldırgan, aradaki sunucudan "
                   "kullanıcının anahtarlarını kullanabilir.",
            fix="sshd_config: AllowAgentForwarding no",
            target=path,
        ))

    if get("logingracetime", "120") in ("", "120") and "logingracetime" not in cfg:
        pass  # varsayılan, raporlamaya değmez

    if get("loglevel", "info") not in ("info", "verbose", "debug"):
        out.append(finding(
            "sshaudit", "log_level", "low",
            "SSH log seviyesi düşük (%s)" % get("loglevel"),
            detail="Düşük log seviyesi saldırı denemelerinin izlenmesini zorlaştırır.",
            fix="sshd_config: LogLevel INFO",
            target=path,
        ))
    return out
