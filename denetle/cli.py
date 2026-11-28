"""denetle komut satırı."""

from __future__ import annotations

import argparse
import os
import platform as _platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from .model import Report, Severity
from .modules import all_modules, get_module
from .modules.base import AuditContext
from .report import render_console, render_html, render_json


# modül için gerekli bağlam alanı → CLI seçeneği
NEEDS_FLAG = {
    "path": None,
    "web": "web_url",
    "ioc": "ioc_file",
    "baseline": "baseline",
    "nmap": "nmap_before",
    "system": None,
    "dns": None,
}


def build_context(args) -> AuditContext:
    return AuditContext(
        target=args.target or ".",
        web_url=args.web or "",
        baseline=args.baseline or "",
        nmap_before=args.nmap_before or "",
        nmap_after=args.nmap_after or "",
        ioc_file=args.ioc or "",
        scopes=args.domain or [],
        max_files=args.max_files,
    )


def run_audit(ctx: AuditContext, only: Optional[List[str]] = None,
              skip: Optional[List[str]] = None) -> Report:
    report = Report(
        target=ctx.target if not ctx.web_url else ctx.web_url,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        platform="%s %s" % (_platform.system(), _platform.machine()),
    )
    for mod in all_modules():
        if only and mod.name not in only:
            continue
        if skip and mod.name in skip:
            continue
        started = time.time()
        try:
            result = mod.run(ctx)
        except Exception as exc:  # modül çökerse denetim devam etsin
            from .model import ModuleResult
            result = ModuleResult(module=mod.name, ok=False, title=mod.title, error=str(exc))
        result.duration_ms = int((time.time() - started) * 1000)
        report.modules.append(result)
    return report


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="denetle",
        description="Sunucu güvenlik denetimi — 13 modül, tek rapor.",
    )
    p.add_argument("target", nargs="?", default=".", help="denetlenecek dizin")
    p.add_argument("--web", help="HTTP/TLS denetimi için URL")
    p.add_argument("--ioc", help="IOC listesi dosyası")
    p.add_argument("--baseline", help="hashaudit baseline JSON")
    p.add_argument("--nmap-before", help="önceki nmap çıktısı")
    p.add_argument("--nmap-after", help="yeni nmap çıktısı")
    p.add_argument("--domain", action="append", help="DNS modülü için alan adı")
    p.add_argument("--only", help="yalnızca bu modüller (virgülle)")
    p.add_argument("--skip", help="bu modülleri atla (virgülle)")
    p.add_argument("--max-files", type=int, default=20000)
    p.add_argument("--report", help="HTML rapor çıktısı")
    p.add_argument("--json", dest="json_out", help="JSON rapor çıktısı")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--quiet", action="store_true", help="konsol çıktısı yok")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"],
                   default="none", help="bu önem ve üstünde çıkış kodu 1")
    p.add_argument("--list", action="store_true", help="modülleri listele")
    args = p.parse_args(argv)

    if args.list:
        for m in all_modules():
            print("%-12s %-45s (girdi: %s)" % (m.name, m.title, m.needs))
        return 0

    only = [s.strip() for s in args.only.split(",")] if args.only else None
    skip = [s.strip() for s in args.skip.split(",")] if args.skip else None

    if only:
        for name in only:
            if get_module(name) is None:
                print("hata: bilinmeyen modül: %s" % name, file=sys.stderr)
                return 2

    ctx = build_context(args)
    report = run_audit(ctx, only, skip)

    if not args.quiet:
        print(render_console(report, color=not args.no_color and sys.stdout.isatty()))
    if args.report:
        Path(args.report).write_text(render_html(report), encoding="utf-8")
        print("HTML rapor: %s" % args.report, file=sys.stderr)
    if args.json_out:
        Path(args.json_out).write_text(render_json(report), encoding="utf-8")
        print("JSON rapor: %s" % args.json_out, file=sys.stderr)

    if args.fail_on != "none":
        threshold = Severity(args.fail_on)
        worst = min((f.severity.rank for f in report.findings), default=99)
        if worst <= threshold.rank:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
