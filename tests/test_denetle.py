"""denetle testleri."""

import json
import os
import stat
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from denetle.cli import run_audit
from denetle.model import Report, Severity, to_severity
from denetle.modules.base import AuditContext


# ---- model -----------------------------------------------------------------
def test_severity_weights_ordered():
    assert Severity.CRITICAL.weight > Severity.HIGH.weight
    assert Severity.HIGH.weight > Severity.MEDIUM.weight
    assert Severity.MEDIUM.weight > Severity.LOW.weight
    assert Severity.INFO.weight == 0


def test_to_severity_aliases():
    assert to_severity("crit") == Severity.CRITICAL
    assert to_severity("HIGH") == Severity.HIGH
    assert to_severity("fail") == Severity.HIGH
    assert to_severity("pass") == Severity.INFO
    assert to_severity("bilinmeyen") == Severity.LOW


def test_report_score_and_grade():
    r = Report(target="/x")
    assert r.score == 100 and r.grade == "A"


def test_report_grade_boundaries():
    from denetle.model import Finding
    r = Report(target="/x")
    from denetle.modules.base import finding
    # 2 high = 50 puan
    from denetle.model import ModuleResult
    r.modules = [ModuleResult(module="m", ok=True, title="t",
                              findings=[finding("m", "r", "high", "t"),
                                        finding("m", "r2", "high", "t2")])]
    assert r.score == 70 and r.grade in ("C", "D")


# ---- permlens --------------------------------------------------------------
def test_permlens_finds_world_writable(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("a")
    os.chmod(f, 0o666)
    rep = run_audit(AuditContext(str(tmp_path)), only=["permlens"])
    rules = [x.rule for x in rep.findings]
    assert "world_writable" in rules


def test_permlens_clean_file_no_finding(tmp_path):
    f = tmp_path / "y.txt"
    f.write_text("a")
    os.chmod(f, 0o644)
    rep = run_audit(AuditContext(str(tmp_path)), only=["permlens"])
    assert not [x for x in rep.findings if x.rule == "world_writable"]


# ---- envguard --------------------------------------------------------------
def test_envguard_finds_aws_key(tmp_path):
    # değeri çalışma anında üret (sahte ama biçimsel)
    key = "AKIA" + "ABCDEFGHIJKLMNOP"   # 20 karakter toplam
    (tmp_path / ".env").write_text("AWS_KEY=%s\n" % key)
    rep = run_audit(AuditContext(str(tmp_path)), only=["envguard"])
    assert any(x.rule == "aws_access_key" for x in rep.findings)


def test_envguard_finds_github_token(tmp_path):
    tok = "ghp_" + "a" * 36
    (tmp_path / ".env").write_text("TOKEN=%s\n" % tok)
    rep = run_audit(AuditContext(str(tmp_path)), only=["envguard"])
    assert any(x.rule == "github_token" for x in rep.findings)


def test_envguard_finds_private_key(tmp_path):
    # başlık çalışma anında kurulur: depoda düz metin anahtar görünmesin
    header = "-----BEGIN " + "RSA PRIVATE KEY" + "-----"
    (tmp_path / "id_rsa").write_text(header + "\nabc\n")
    rep = run_audit(AuditContext(str(tmp_path)), only=["envguard"])
    assert any(x.rule == "private_key" for x in rep.findings)


def test_envguard_ignores_plain_text(tmp_path):
    (tmp_path / "a.txt").write_text("bu bir normal metin, sır yok\n")
    rep = run_audit(AuditContext(str(tmp_path)), only=["envguard"])
    assert rep.findings == []


# ---- sshaudit --------------------------------------------------------------
def test_sshaudit_flags_password_auth():
    from denetle.modules.sshaudit_mod import _checks, _parse
    cfg = _parse.__wrapped__ if hasattr(_parse, "__wrapped__") else None
    # doğrudan _checks kullan
    findings = _checks({"passwordauthentication": "yes"}, "/etc/ssh/sshd_config")
    assert any(f.rule == "password_auth" and f.severity == Severity.HIGH
               for f in findings)


def test_sshaudit_flags_root_login():
    from denetle.modules.sshaudit_mod import _checks
    findings = _checks({"permitrootlogin": "yes"}, "x")
    assert any(f.rule == "permit_root_login" for f in findings)


def test_sshaudit_accepts_hardened():
    from denetle.modules.sshaudit_mod import _checks
    cfg = {
        "permitrootlogin": "no", "passwordauthentication": "no",
        "permitemptypasswords": "no", "pubkeyauthentication": "yes",
        "maxauthtries": "3", "x11forwarding": "no",
        "allowagentforwarding": "no", "loglevel": "info",
    }
    findings = _checks(cfg, "x")
    assert findings == []


# ---- scancompare -----------------------------------------------------------
def test_scancompare_detects_new_port(tmp_path):
    before = tmp_path / "b.txt"
    after = tmp_path / "a.txt"
    before.write_text("22/tcp   open  ssh     OpenSSH 9.6\n")
    after.write_text("22/tcp   open  ssh     OpenSSH 9.6\n3306/tcp open  mysql   MySQL 8.0\n")
    ctx = AuditContext(str(tmp_path), nmap_before=str(before), nmap_after=str(after))
    rep = run_audit(ctx, only=["scancompare"])
    opened = [f for f in rep.findings if f.rule == "port_opened"]
    assert len(opened) == 1
    assert opened[0].severity == Severity.HIGH   # mysql riskli


def test_scancompare_clean_when_same(tmp_path):
    before = tmp_path / "b.txt"
    after = tmp_path / "a.txt"
    txt = "22/tcp   open  ssh\n"
    before.write_text(txt)
    after.write_text(txt)
    ctx = AuditContext(str(tmp_path), nmap_before=str(before), nmap_after=str(after))
    rep = run_audit(ctx, only=["scancompare"])
    assert rep.findings == []


# ---- iocscan ---------------------------------------------------------------
def test_iocscan_finds_matching_ip(tmp_path):
    good = "203.0.113.9"
    (tmp_path / "srv.log").write_text("baglanti: %s\n" % good)
    ioc = tmp_path / "ioc.txt"
    ioc.write_text(good + "\n")
    ctx = AuditContext(str(tmp_path), ioc_file=str(ioc))
    rep = run_audit(ctx, only=["iocscan"])
    assert any(f.evidence.get("value") == good for f in rep.findings)


def test_iocscan_skips_invalid_ip(tmp_path):
    (tmp_path / "srv.log").write_text("baglanti: 198.51.100.777\n")
    ioc = tmp_path / "ioc.txt"
    ioc.write_text("198.51.100.777\n")
    ctx = AuditContext(str(tmp_path), ioc_file=str(ioc))
    rep = run_audit(ctx, only=["iocscan"])
    assert rep.findings == []


# ---- logmask ---------------------------------------------------------------
def test_luhn():
    from denetle.modules.logmask_luhn import luhn_ok
    assert luhn_ok("4539578763621486") is True
    assert luhn_ok("1234567890123456") is False


def test_logmask_finds_card(tmp_path):
    (tmp_path / "pay.log").write_text("kart=4539578763621486 odeme\n")
    rep = run_audit(AuditContext(str(tmp_path)), only=["logmask"])
    assert any(f.rule == "credit_card" for f in rep.findings)


def test_logmask_ignores_non_luhn(tmp_path):
    (tmp_path / "x.log").write_text("id=1234567890123456\n")
    rep = run_audit(AuditContext(str(tmp_path)), only=["logmask"])
    assert not [f for f in rep.findings if f.rule == "credit_card"]


# ---- yaraforge -------------------------------------------------------------
def test_yaraforge_builds_rule(tmp_path):
    ioc = tmp_path / "ioc.txt"
    ioc.write_text("evil.com\n203.0.113.9\n")
    ctx = AuditContext(str(tmp_path), ioc_file=str(ioc))
    rep = run_audit(ctx, only=["yaraforge"])
    assert any(f.rule == "rule_ready" for f in rep.findings)


def test_yara_rule_uses_nocase():
    from denetle.modules.yaraforge_mod import build_rule
    rule = build_rule(["Malware.exe"], "test")
    assert "rule ioc_test" in rule
    assert "nocase" in rule
    assert "any of them" in rule


# ---- rapor -----------------------------------------------------------------
def test_html_report_renders(tmp_path):
    from denetle.report import render_html
    f = tmp_path / "z.txt"
    f.write_text("a")
    os.chmod(f, 0o666)
    rep = run_audit(AuditContext(str(tmp_path)), only=["permlens"])
    html = render_html(rep)
    assert "<html" in html
    assert "denetle raporu" in html


def test_json_report_serializable(tmp_path):
    rep = run_audit(AuditContext(str(tmp_path)), only=["permlens"])
    data = json.loads(json.dumps(rep.to_dict()))
    assert "score" in data and "modules" in data


# ---- CLI -------------------------------------------------------------------
def test_cli_only_and_fail_on(tmp_path):
    from denetle.cli import main
    f = tmp_path / "w.txt"
    f.write_text("a")
    os.chmod(f, 0o666)
    code = main([str(tmp_path), "--only", "permlens", "--quiet",
                 "--fail-on", "medium", "--no-color"])
    assert code == 1


def test_cli_clean_exit_zero(tmp_path):
    from denetle.cli import main
    (tmp_path / "ok.txt").write_text("a")
    os.chmod(tmp_path / "ok.txt", 0o644)
    code = main([str(tmp_path), "--only", "permlens", "--quiet"])
    assert code == 0


def test_module_crash_does_not_stop_audit(tmp_path, monkeypatch):
    from denetle.modules import registry
    from denetle.modules.permlens_mod import PermlensModule

    def boom(self, ctx):
        raise RuntimeError("kasıtlı hata")
    monkeypatch.setattr(PermlensModule, "run", boom)
    rep = run_audit(AuditContext(str(tmp_path)))
    m = [x for x in rep.modules if x.module == "permlens"][0]
    assert m.status == "error"
    assert "kasıtlı" in m.error
