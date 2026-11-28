"""Modül tabanı: ad, açıklama, çalıştırma imzası, kayıt."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional

from ..model import Finding, ModuleResult, Severity, to_severity

# kayıt sırası
registry: List[type] = []


def register(cls):
    registry.append(cls)
    return cls


class Module(ABC):
    """Tek bir denetim modülü."""

    name: str = "base"
    title: str = "Temel modül"
    needs: str = "path"        # path / web / file / history
    weight: int = 10           # raporda ağırlığı (sıralama için)

    @abstractmethod
    def run(self, ctx: "AuditContext") -> ModuleResult:
        """Modülü çalıştırır."""

    def result(self, findings: List[Finding], duration_ms: int = 0) -> ModuleResult:
        return ModuleResult(module=self.name, ok=True, title=self.title,
                            findings=findings, duration_ms=duration_ms)


class AuditContext:
    """Denetim sırasında modüllerin paylaştığı girdiler."""

    def __init__(self, target: str, *, web_url: str = "",
                 baseline: str = "", nmap_before: str = "", nmap_after: str = "",
                 ioc_file: str = "", scopes: Optional[List[str]] = None,
                 max_files: int = 20000) -> None:
        self.target = target
        self.web_url = web_url
        self.baseline = baseline
        self.nmap_before = nmap_before
        self.nmap_after = nmap_after
        self.ioc_file = ioc_file
        self.scopes = scopes or []
        self.max_files = max_files


def finding(module: str, rule: str, severity, title: str,
            detail: str = "", fix: str = "", target: str = "",
            reference: str = "", **evidence) -> Finding:
    """Kısa yardımcı — modüllerin bulgu üretmesi."""
    return Finding(
        module=module, rule=rule, severity=to_severity(severity),
        title=title, detail=detail, fix=fix, target=target,
        reference=reference, evidence=evidence,
    )
