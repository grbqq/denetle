"""Kontrol modülleri — her modül tek bir güvenlik alanını denetler."""

from __future__ import annotations

from typing import Dict, List, Optional, Type

from .base import Module, registry
from . import envguard_mod, permlens_mod, sshaudit_mod, webhdr_mod
from . import certwatch_mod, iocscan_mod, hashaudit_mod, passpolicy_mod
from . import dnsbudget_mod, logmask_mod, yaraforge_mod, logslice_mod
from . import scancompare_mod

__all__ = ["Module", "registry", "all_modules", "get_module"]


def all_modules() -> List[Module]:
    """Kayıtlı tüm modül örnekleri (sıralı)."""
    return [cls() for cls in registry]


def get_module(name: str) -> Optional[Module]:
    for cls in registry:
        if cls.name == name:
            return cls()
    return None
