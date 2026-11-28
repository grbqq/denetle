"""Parola ve hesap politikası denetimi — /etc/passwd, /etc/shadow, login.defs."""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Dict, List, Optional

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding


@register
class PasspolicyModule(Module):
    name = "passpolicy"
    title = "Parola ve hesap politikası"
    needs = "system"

    def run(self, ctx: AuditContext) -> ModuleResult:
        t0 = time.time()
        findings: List[Finding] = []
        passwd = _read("/etc/passwd")
        if passwd is None:
            r = self.result([])
            r.skipped = "/etc/passwd okunamadı"
            return r
        findings += _check_accounts(passwd)
        shadow = _read("/etc/shadow")
        if shadow:
            findings += _check_hashes(shadow)
        defs = _read("/etc/login.defs")
        if defs:
            findings += _check_login_defs(defs)
        ms = int((time.time() - t0) * 1000)
        return self.result(findings, ms)


def _read(path: str) -> Optional[str]:
    try:
        if not os.access(path, os.R_OK):
            return None
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _check_accounts(text: str) -> List[Finding]:
    out: List[Finding] = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        user, _, uid, gid, _, home, shell = parts[:7]
        if uid in ("0",) and user != "root":
            out.append(finding(
                "passpolicy", "extra_root", "critical",
                "root yetkili ikinci hesap: %s" % user,
                detail="uid=0 olan başka bir hesap var. Bu bir arka kapı olabilir.",
                fix="Hesabı incele; gereksizse: userdel %s" % user,
                target="/etc/passwd", user=user,
            ))
        if shell in ("/bin/bash", "/bin/sh", "/usr/bin/bash") and home in ("", "/"):
            out.append(finding(
                "passpolicy", "no_home_shell", "low",
                "Ev dizini olmayan kabuk hesabı: %s" % user,
                detail="Ev dizini yok ama giriş kabuğu var; yanlış yapılandırma.",
                fix="Kabuğu nologin yap veya ev dizini ekle",
                target="/etc/passwd", user=user,
            ))
    return out


def _check_hashes(text: str) -> List[Finding]:
    out: List[Finding] = []
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) < 2:
            continue
        user, h = parts[0], parts[1]
        if not h:
            out.append(finding(
                "passpolicy", "empty_password", "critical",
                "Parolasız hesap: %s" % user,
                detail="/etc/shadow'da parola alanı boş — parolasız giriş.",
                fix="Parola ata veya hesabı kilitle",
                target="/etc/shadow", user=user,
            ))
            continue
        if h.startswith(("$1$",)):
            out.append(finding(
                "passpolicy", "md5_hash", "high",
                "Zayıf hash (MD5): %s" % user,
                detail="Parola MD5 ile saklanmış — hızlı kırılır.",
                fix="Parolayı yenile: passwd %s (sha512/bcrypt)" % user,
                target="/etc/shadow", user=user,
            ))
        elif h.startswith(("$2",)):
            out.append(finding(
                "passpolicy", "bcrypt_ok", "info",
                "Parola bcrypt ile saklanıyor: %s" % user,
                detail="bcrypt güvenli bir yöntem.",
                fix="", target="/etc/shadow", user=user,
            ))
        elif h.startswith("$") is False and h not in ("*", "!", "!!", "x"):
            out.append(finding(
                "passpolicy", "legacy_hash", "high",
                "Eski/des şifreleme: %s" % user,
                detail="Hash biçimi tanınmadı veya DES (kırılması saniyeler sürer).",
                fix="Parolayı yenile: passwd %s" % user,
                target="/etc/shadow", user=user,
            ))
    return out


def _check_login_defs(text: str) -> List[Finding]:
    out: List[Finding] = []
    cfg: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            cfg[parts[0]] = parts[1]
    minlen = cfg.get("PASS_MIN_LEN")
    if minlen:
        try:
            if int(minlen) < 8:
                out.append(finding(
                    "passpolicy", "minlen_short", "medium",
                    "Asgari parola uzunluğu %s (8 önerilir)" % minlen,
                    detail="PASS_MIN_LEN çok kısa; kısa parolalar hızlı kırılır.",
                    fix="/etc/login.defs: PASS_MIN_LEN 8",
                    target="/etc/login.defs", current=minlen,
                ))
        except ValueError:
            pass
    maxdays = cfg.get("PASS_MAX_DAYS")
    if maxdays:
        try:
            if int(maxdays) > 365:
                out.append(finding(
                    "passpolicy", "maxdays_long", "low",
                    "Parola değiştirme süresi %s gün" % maxdays,
                    detail="Parolalar çok uzun süre değiştirilmiyor.",
                    fix="/etc/login.defs: PASS_MAX_DAYS 365",
                    target="/etc/login.defs", current=maxdays,
                ))
        except ValueError:
            pass
    return out
