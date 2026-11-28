"""Dosya izin denetimi — SUID, SGID, dünya-yazılabilir, sahipsiz."""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path
from typing import Iterator, List, Tuple

from ..model import Finding, ModuleResult
from .base import AuditContext, Module, register, finding

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv",
             ".pytest_cache", "Library", ".Trash"}

SENSITIVE = {"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/hosts"}


@register
class PermlensModule(Module):
    name = "permlens"
    title = "Dosya izinleri (SUID/SGID/dünya-yazılabilir)"
    needs = "path"

    def run(self, ctx: AuditContext) -> ModuleResult:
        t0 = time.time()
        findings: List[Finding] = []
        root = Path(ctx.target)
        n = 0
        for path, st in _walk(root, ctx.max_files):
            n += 1
            for f in _check(path, st):
                findings.append(f)
        ms = int((time.time() - t0) * 1000)
        r = self.result(findings, ms)
        r.findings = findings
        return r


def _walk(root: Path, limit: int) -> Iterator[Tuple[str, os.stat_result]]:
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames + dirnames:
            if count >= limit:
                return
            p = os.path.join(dirpath, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            count += 1
            yield p, st


def _check(path: str, st: os.stat_result) -> List[Finding]:
    out: List[Finding] = []
    mode = st.st_mode
    octal = "%04o" % stat.S_IMODE(mode)
    perm = stat.filemode(mode)

    is_file = stat.S_ISREG(mode)

    # SUID
    if mode & stat.S_ISUID and is_file:
        sev = "high" if st.st_uid == 0 else "medium"
        out.append(finding(
            "permlens", "suid", sev,
            "SUID biti açık: %s" % os.path.basename(path),
            detail="Bu dosya çalıştırıldığında dosya sahibinin (uid=%d) yetkisiyle çalışır. "
                   "Sahibi root ise herhangi bir kullanıcı root yetkisi kazanabilir." % st.st_uid,
            fix="Gerekmiyorsa: chmod u-s %s" % path,
            target=path, mode=octal, perm=perm, owner_uid=st.st_uid,
        ))

    # SGID
    if mode & stat.S_ISGID and is_file:
        out.append(finding(
            "permlens", "sgid", "low",
            "SGID biti açık: %s" % os.path.basename(path),
            detail="Dosya, sahibinin grubunun yetkisiyle çalışır.",
            fix="Gerekmiyorsa: chmod g-s %s" % path,
            target=path, mode=octal, perm=perm,
        ))

    # dünya-yazılabilir
    if mode & stat.S_IWOTH:
        # sticky bit'li /tmp gibi dizinler normaldir
        if stat.S_ISDIR(mode) and (mode & stat.S_ISVTX):
            pass
        else:
            sev = "high" if path in SENSITIVE else "medium"
            out.append(finding(
                "permlens", "world_writable", sev,
                "Herkesin yazabildiği: %s" % path,
                detail="Herhangi bir kullanıcı bu dosyayı/dizini değiştirebilir "
                       "veya içine kötü amaçlı kod koyabilir.",
                fix="chmod o-w %s" % path,
                target=path, mode=octal, perm=perm,
            ))

    # sahipsiz (kullanıcı/grubu yok)
    if is_file or stat.S_ISDIR(mode):
        if not _uid_exists(st.st_uid):
            out.append(finding(
                "permlens", "orphan_uid", "low",
                "Sahibi olmayan dosya: %s" % path,
                detail="Sahip uid=%d sistemde tanımlı değil. Silinen bir hesabın "
                       "dosyası ya da farklı sistemden kopyalanmış olabilir." % st.st_uid,
                fix="chown uygun_kullanici %s" % path,
                target=path, uid=st.st_uid,
            ))
    return out


_uid_cache: dict = {}


def _uid_exists(uid: int) -> bool:
    if uid in _uid_cache:
        return _uid_cache[uid]
    try:
        import pwd
        pwd.getpwuid(uid)
        ok = True
    except (KeyError, ImportError):
        ok = False
    _uid_cache[uid] = ok
    return ok
