"""Backwards-compatible shim for AstraCradle discovery.

The generic implementation lives in :mod:`scryvane.core.module_path` (two
modules now share it). This module stays so older imports keep working and so
AstraCradle-specific call sites read naturally.
"""

from __future__ import annotations

from .module_path import ASTRACRADLE as _SPEC
from .module_path import ROOT  # re-exported for callers

__all__ = ["ROOT", "PACKAGE", "DEFAULT", "candidates", "find", "available",
           "resolved"]

PACKAGE = _SPEC.package
DEFAULT = _SPEC.default


def candidates() -> list[str]:
    return _SPEC.candidates()


def find() -> str | None:
    return _SPEC.find()


def available() -> bool:
    return _SPEC.available()


def resolved() -> str:
    return _SPEC.resolved()
