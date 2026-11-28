"""Rapor üreteçleri — konsol, JSON, HTML."""

from __future__ import annotations

import json
from typing import List

from .model import Report, Severity

SEV_COLOR = {
    Severity.CRITICAL: "\033[91m", Severity.HIGH: "\033[91m",
    Severity.MEDIUM: "\033[93m", Severity.LOW: "\033[96m",
    Severity.INFO: "\033[90m",
}
RESET = "\033[0m"


def render_console(report: Report, *, color: bool = True) -> str:
    def c(text: str, sev: Severity) -> str:
        return f"{SEV_COLOR.get(sev, '')}{text}{RESET}" if color else text

    lines: List[str] = []
    lines.append("")
    lines.append("═" * 62)
    lines.append("  denetle — sunucu güvenlik denetimi")
    lines.append("  hedef: %s" % report.target)
    lines.append("  platform: %s" % report.platform)
    lines.append("═" * 62)

    # modül durumu
    lines.append("")
    lines.append("MODÜLLER")
    for m in report.modules:
        mark = "✓" if m.status == "ok" else "─"
        detail = ""
        if m.status == "skipped":
            detail = " (atlandı: %s)" % m.skipped
        elif m.status == "error":
            detail = " (HATA: %s)" % m.error
        else:
            detail = " — %d bulgu, %d ms" % (len(m.findings), m.duration_ms)
        lines.append("  %s %-12s %s%s" % (mark, m.module, m.title, detail))

    # skor
    lines.append("")
    lines.append("SKOR")
    counts = {s: report.count(s) for s in Severity}
    lines.append("  %d/100  →  %s" % (report.score, report.grade))
    parts = []
    for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        if counts[s]:
            parts.append(c("%d %s" % (counts[s], s.value), s))
    if parts:
        lines.append("  " + " | ".join(parts))

    # en önemli bulgular
    top = report.top_findings(12)
    if top:
        lines.append("")
        lines.append("EN ÖNEMLİ BULGULAR")
        for f in top:
            lines.append("")
            lines.append("  %s [%s] %s" % (c("●", f.severity), f.severity.value.upper(), f.title))
            if f.detail:
                for chunk in _wrap(f.detail, 58):
                    lines.append("      %s" % chunk)
            if f.fix:
                for chunk in _wrap("Düzeltme: " + f.fix, 56):
                    lines.append("      %s" % chunk)
        if len(report.findings) > len(top):
            lines.append("")
            lines.append("  … ve %d bulgu daha" % (len(report.findings) - len(top)))
    else:
        lines.append("")
        lines.append(c("  Temiz — bulgu yok.", Severity.INFO))

    lines.append("")
    return "\n".join(lines)


def _wrap(text: str, width: int) -> List[str]:
    words = str(text).split()
    out, cur = [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            if cur:
                out.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    if cur:
        out.append(cur)
    return out or [""]


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)


def render_html(report: Report, title: str = "denetle raporu") -> str:
    rows = []
    for m in report.modules:
        for f in m.findings:
            rows.append(
                "<tr class='%s'><td><span class='sev'>%s</span></td>"
                "<td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                % (f.severity.value, f.severity.value.upper(),
                   _esc(f.module), _esc(f.title), _esc(f.detail), _esc(f.fix)))
    module_rows = []
    for m in report.modules:
        module_rows.append(
            "<tr><td>%s</td><td>%s</td><td class='n'>%d</td><td class='n'>%d ms</td></tr>"
            % (_esc(m.module), _esc(m.status), len(m.findings), m.duration_ms))
    counts = {s.value: report.count(s) for s in Severity}
    return """<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8"><title>%s</title>
<style>
body{font:14px/1.6 ui-sans-serif,system-ui,-apple-system,sans-serif;background:#0b0f16;color:#d5dee8;margin:0;padding:32px}
h1{font-size:22px;margin:0 0 6px} .sub{color:#6b7d92;margin-bottom:24px}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:26px}
.card{background:#131b26;border:1px solid #20303f;border-radius:12px;padding:16px 22px;min-width:130px}
.card .k{color:#6b7d92;font-size:11px;text-transform:uppercase;letter-spacing:.6px}
.card .v{font-size:28px;font-weight:700;color:#fff;margin-top:4px}
h2{font-size:14px;text-transform:uppercase;letter-spacing:1px;color:#6b7d92;margin:30px 0 10px}
table{width:100%%;border-collapse:collapse;background:#131b26;border-radius:12px;overflow:hidden}
th{text-align:left;padding:10px 12px;background:#0f1721;color:#6b7d92;font-size:11px;text-transform:uppercase}
td{padding:9px 12px;border-top:1px solid #1b2735;vertical-align:top}
td.n{text-align:right;font-variant-numeric:tabular-nums}
.sev{font-size:11px;font-weight:700;padding:2px 8px;border-radius:20px}
tr.critical .sev{background:#4a1226;color:#ff4d8f}
tr.high .sev{background:#431416;color:#ff6b6b}
tr.medium .sev{background:#443411;color:#ffb03a}
tr.low .sev{background:#123040;color:#4db8ff}
tr.info .sev{background:#1a2330;color:#8fa3b8}
.grade{font-size:52px;font-weight:800;line-height:1}
.foot{color:#6b7d92;font-size:11px;margin-top:26px}
</style></head><body>
<h1>%s</h1>
<div class="sub">hedef: %s · platform: %s · %s</div>
<div class="cards">
<div class="card"><div class="k">skor</div><div class="v">%d<small style="font-size:14px;color:#6b7d92">/100</small></div></div>
<div class="card"><div class="k">not</div><div class="v grade">%s</div></div>
<div class="card"><div class="k">kritik</div><div class="v">%d</div></div>
<div class="card"><div class="k">yüksek</div><div class="v">%d</div></div>
<div class="card"><div class="k">orta</div><div class="v">%d</div></div>
<div class="card"><div class="k">düşük</div><div class="v">%d</div></div>
</div>
<h2>Bulgular</h2>
<table><thead><tr><th>önem</th><th>modül</th><th>bulgu</th><th>açıklama</th><th>düzeltme</th></tr></thead>
<tbody>%s</tbody></table>
<h2>Modüller</h2>
<table><thead><tr><th>modül</th><th>durum</th><th>bulgu</th><th>süre</th></tr></thead>
<tbody>%s</tbody></table>
<div class="foot">denetle — sunucu güvenlik denetimi · savunma amaçlı açık kaynak</div>
</body></html>""" % (
        _esc(title), _esc(title), _esc(report.target), _esc(report.platform),
        _esc(report.generated_at), report.score, report.grade,
        counts["critical"], counts["high"], counts["medium"], counts["low"],
        "".join(rows) or "<tr><td colspan='5'>bulgu yok</td></tr>",
        "".join(module_rows),
    )


def _esc(v) -> str:
    return (str(v).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))
