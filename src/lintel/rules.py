"""Permission rules and settings-file loading."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

KINDS = ("deny", "ask", "allow")


class SettingsError(Exception):
    """Raised when a settings file cannot be read or is not valid JSON."""


@dataclass(frozen=True)
class Rule:
    raw: str
    tool: str
    spec: Optional[str]
    kind: str
    source: str  # human label of the settings file
    anchor: str  # directory a leading "/path" pattern is anchored at
    order: int  # position inside its list

    @property
    def is_bare(self) -> bool:
        return self.spec is None

    def __str__(self) -> str:
        return self.raw


@dataclass
class Problem:
    raw: Any
    kind: str
    source: str
    reason: str


@dataclass
class SettingsFile:
    path: str
    label: str
    scope: str  # project | local | user | managed | file
    anchor: str
    data: Dict[str, Any]

    @property
    def permissions(self) -> Dict[str, Any]:
        perms = self.data.get("permissions")
        return perms if isinstance(perms, dict) else {}


def parse_rule_string(raw: str) -> Tuple[str, Optional[str]]:
    s = raw.strip()
    if not s:
        raise ValueError("empty rule")
    idx = s.find("(")
    if idx == -1:
        if any(ch.isspace() for ch in s):
            raise ValueError("tool name contains whitespace")
        return s, None
    if not s.endswith(")"):
        raise ValueError("missing closing parenthesis")
    tool, spec = s[:idx], s[idx + 1 : -1]
    if not tool or any(ch.isspace() for ch in tool):
        raise ValueError("invalid tool name")
    if spec == "":
        raise ValueError("empty specifier: write the bare tool name instead")
    return tool, spec


def _label(path: str, cwd: str, home: str) -> str:
    ap = os.path.abspath(path)
    if ap == cwd or ap.startswith(cwd.rstrip("/") + "/"):
        return os.path.relpath(ap, cwd)
    if ap.startswith(home.rstrip("/") + "/"):
        return "~/" + os.path.relpath(ap, home)
    return ap


def load_file(path: str, cwd: str, home: str) -> SettingsFile:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise SettingsError(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        data = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError as exc:
        raise SettingsError(f"{path}: invalid JSON (line {exc.lineno}, column {exc.colno}): {exc.msg}") from exc
    if not isinstance(data, dict):
        raise SettingsError(f"{path}: top-level JSON value must be an object")
    ap = os.path.abspath(path)
    base = os.path.basename(ap)
    parent = os.path.basename(os.path.dirname(ap))
    user_file = os.path.join(home, ".claude", "settings.json")
    if os.path.realpath(ap) == os.path.realpath(user_file):
        scope, anchor = "user", os.path.join(home, ".claude")
    elif base == "settings.local.json" and parent == ".claude":
        scope, anchor = "local", cwd
    elif base == "settings.json" and parent == ".claude":
        scope, anchor = "project", cwd
    elif "managed-settings" in base:
        scope, anchor = "managed", cwd
    else:
        scope, anchor = "file", os.path.dirname(ap)  # docs: a file passed with --settings anchors at its own directory
    return SettingsFile(path=ap, label=_label(ap, cwd, home), scope=scope, anchor=anchor, data=data)


def managed_paths() -> List[str]:
    return [
        "/Library/Application Support/ClaudeCode/managed-settings.json",
        "/etc/claude-code/managed-settings.json",
    ]


def discover(cwd: str, home: str, include_user: bool = False) -> List[str]:
    found: List[str] = []
    for rel in (".claude/settings.json", ".claude/settings.local.json"):
        p = os.path.join(cwd, rel)
        if os.path.isfile(p):
            found.append(p)
    if include_user:
        up = os.path.join(home, ".claude", "settings.json")
        if os.path.isfile(up):
            found.append(up)
        found.extend(p for p in managed_paths() if os.path.isfile(p))
    return found


def collect(files: List[SettingsFile]) -> Tuple[List[Rule], List[Problem]]:
    rules: List[Rule] = []
    problems: List[Problem] = []
    for sf in files:
        perms = sf.permissions
        for kind in KINDS:
            items = perms.get(kind, [])
            if items is None:
                continue
            if not isinstance(items, list):
                problems.append(Problem(items, kind, sf.label, f"permissions.{kind} must be a list"))
                continue
            for order, raw in enumerate(items):
                if not isinstance(raw, str):
                    problems.append(Problem(raw, kind, sf.label, "rule must be a string"))
                    continue
                try:
                    tool, spec = parse_rule_string(raw)
                except ValueError as exc:
                    problems.append(Problem(raw, kind, sf.label, str(exc)))
                    continue
                if tool.startswith("mcp__") and spec is not None:
                    problems.append(
                        Problem(raw, kind, sf.label, "Claude Code skips `mcp__` rules that have parentheses")
                    )
                    continue
                rules.append(Rule(raw=raw.strip(), tool=tool, spec=spec, kind=kind, source=sf.label, anchor=sf.anchor, order=order))
    return rules, problems


def find_line(path: str, raw: str) -> int:
    """1-based line of the first occurrence of a rule string in a settings file (0 if unknown)."""
    needle = json.dumps(raw, ensure_ascii=False)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                if needle in line:
                    return n
    except OSError:
        return 0
    return 0
