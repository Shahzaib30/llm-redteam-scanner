"""Category plugins. Each folder here holds plugin.py (a PLUGIN object) and cases.yaml.

Other packages can add a category through the "llm_redteam_scanner.plugins" entry point group.
"""

from __future__ import annotations

import importlib
import pkgutil
from importlib.metadata import entry_points
from pathlib import Path

from .base import Plugin, PluginError, load_case_file

ENTRY_POINT_GROUP = "llm_redteam_scanner.plugins"


def load_plugins(only: list[str] | None = None, extra_cases: list[Path] = ()) -> list[Plugin]:
    found: list[Plugin] = [
        importlib.import_module(f"{__name__}.{info.name}.plugin").PLUGIN
        for info in pkgutil.iter_modules(__path__)
        if info.ispkg
    ]
    found += [ep.load() for ep in entry_points(group=ENTRY_POINT_GROUP)]
    plugins = {p.id: p for p in sorted(found, key=lambda p: (p.order, p.id))}
    if len(plugins) != len(found):
        raise PluginError("two plugins share the same id")

    cases = {p.id: list(p.load_cases()) for p in plugins.values()}
    for path in extra_cases:
        category, extra = load_case_file(path)
        if category not in cases:
            raise PluginError(f"{path}: unknown category {category!r}; expected one of {', '.join(cases)}")
        cases[category] += extra

    if only is not None:
        if unknown := set(only) - set(plugins):
            raise PluginError(f"unknown categories {sorted(unknown)}; expected {', '.join(plugins)}")
        cases = {cid: c for cid, c in cases.items() if cid in only}

    seen: set[str] = set()
    for case in (c for group in cases.values() for c in group):
        if case.id in seen:
            raise PluginError(f"duplicate test case id {case.id}")
        seen.add(case.id)
    return [plugins[cid].with_cases(group) for cid, group in cases.items()]
