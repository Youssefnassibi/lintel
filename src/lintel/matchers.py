"""Rule-specifier matchers, modelled on the Claude Code permissions documentation."""

from __future__ import annotations

import os
import re
from functools import lru_cache
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

# --------------------------------------------------------------------------- Bash


@lru_cache(maxsize=2048)
def _bash_regex(spec: str):
    if spec.endswith(":*"):  # ':*' is an equivalent spelling of a trailing ' *'
        spec = spec[:-2] + " *"
    if spec.count("*") == 1 and spec.endswith(" *"):
        # a trailing '*' (the only wildcard) after a space also matches the bare command
        return re.compile("^" + re.escape(spec[:-2]) + r"(?: .*)?$", re.S)
    return re.compile("^" + ".*".join(re.escape(p) for p in spec.split("*")) + "$", re.S)


def bash_spec_matches(spec: Optional[str], text: str) -> bool:
    if spec is None or spec in ("", "*"):
        return True
    return _bash_regex(spec).match(text) is not None


def glob_to_regex(pattern: str, star: str = ".*") -> "re.Pattern[str]":
    return re.compile("^" + star.join(re.escape(p) for p in pattern.split("*")) + "$", re.S)


# --------------------------------------------------------------------------- paths


def normalize_path(path: str, cwd: str, home: str) -> str:
    """Absolute, lexically normalised POSIX path (no filesystem access)."""
    p = path
    if p == "~":
        p = home
    elif p.startswith("~/"):
        p = home.rstrip("/") + "/" + p[2:]
    if not p.startswith("/"):
        p = cwd.rstrip("/") + "/" + p
    out = os.path.normpath(p)
    if out.startswith("//"):
        out = "/" + out.lstrip("/")
    return out


def _gitignore_body(p: str) -> str:
    out: List[str] = []
    i = 0
    n = len(p)
    while i < n:
        c = p[i]
        if c == "*":
            if p.startswith("**", i):
                j = i + 2
                if j < n and p[j] == "/":
                    out.append("(?:.*/)?")
                    i = j + 1
                else:
                    out.append(".*")
                    i = j
                continue
            out.append("[^/]*")
            i += 1
            continue
        if c == "?":
            out.append("[^/]")
            i += 1
            continue
        if c == "[":
            j = p.find("]", i + 2)
            if j > 0:
                cls = p[i + 1 : j]
                if cls.startswith("!"):
                    cls = "^" + cls[1:]
                out.append("[" + cls.replace("\\", "\\\\") + "]")
                i = j + 1
                continue
        if c == "\\" and i + 1 < n:
            out.append(re.escape(p[i + 1]))
            i += 2
            continue
        out.append(re.escape(c))
        i += 1
    return "".join(out)


class PathPattern:
    """A compiled Read/Edit path pattern (gitignore syntax with Claude Code anchors)."""

    def __init__(self, spec: str, kind: str, cwd: str, home: str, anchor: str):
        self.spec = spec
        self.negated = spec.startswith("!")
        s = spec[1:] if self.negated else spec
        # docs: only rules written as `path` or `./path` can be carved out by a `!` rule
        self.relative = not (s.startswith("/") or s.startswith("~/"))
        anchored: Optional[bool]
        if self.negated:
            # docs: a `!` pattern is read relative to the current directory even when `/`, `~/`
            # or `//` follows the `!`, so it cannot reach rules anchored with those prefixes.
            if s.startswith("//"):
                s = s[1:]
            if s.startswith("/"):
                base, pat, anchored = cwd, s[1:], True
            elif s.startswith("./"):
                base, pat, anchored = cwd, s[2:], True
            else:
                base, pat, anchored = cwd, s, None
        elif s.startswith("//"):
            base, pat, anchored = "/", s[2:], True
        elif s.startswith("~/"):
            base, pat, anchored = home, s[2:], True
        elif s.startswith("/"):
            base, pat, anchored = anchor, s[1:], True
        elif s.startswith("./"):
            base, pat, anchored = cwd, s[2:], True
        else:
            base, pat, anchored = cwd, s, None
        self.base = base.rstrip("/") or "/"
        pat = pat.rstrip("/")
        if anchored is None:
            if "/" not in pat:
                anchored = False
            elif re.fullmatch(r"[^/]+/\*\*", pat) and kind in ("deny", "ask"):
                anchored = False  # docs: single directory segment matches at any depth for deny/ask
            else:
                anchored = True
        body = _gitignore_body(pat)
        self.regex = re.compile(("^" if anchored else "^(?:.*/)?") + body + "$")
        # root-directory form of "dir/**" (used for negation carve-out limits)
        self.dir_regex = None
        if pat.endswith("/**"):
            root = _gitignore_body(pat[:-3])
            self.dir_regex = re.compile(("^" if anchored else "^(?:.*/)?") + root + "$")

    def _rel(self, abs_path: str) -> Optional[str]:
        if self.base == "/":
            return abs_path.lstrip("/")
        if abs_path == self.base:
            return ""
        prefix = self.base + "/"
        if abs_path.startswith(prefix):
            return abs_path[len(prefix) :]
        return None

    def matches(self, abs_path: str) -> bool:
        rel = self._rel(abs_path)
        if not rel:
            return False
        parts = rel.split("/")
        for k in range(len(parts), 0, -1):  # the path itself, then each parent directory
            if self.regex.match("/".join(parts[:k])):
                return True
        return False

    def blocks_whole_dir_of(self, abs_path: str) -> bool:
        """True when this (positive) pattern blocks a parent directory of ``abs_path`` as a whole."""
        rel = self._rel(abs_path)
        if not rel:
            return False
        parts = rel.split("/")
        for k in range(len(parts) - 1, 0, -1):
            cand = "/".join(parts[:k])
            if self.regex.match(cand) or (self.dir_regex and self.dir_regex.match(cand)):
                return True
        return False


# --------------------------------------------------------------------------- web


def hostname_of(url: str) -> str:
    u = url.strip()
    if "://" not in u:
        u = "//" + u
    try:
        host = urlsplit(u).hostname or ""
    except ValueError:
        host = ""
    return host.lower().rstrip(".")


def domain_matches(rule_domain: str, host: str) -> bool:
    d = rule_domain.strip().lower().rstrip(".")
    host = host.lower().rstrip(".")
    if d == "*":
        return True
    if d.startswith("*."):
        rest = _domain_regex(d[2:])
        return re.match(r"^(?:[^.]+\.)+" + rest + "$", host) is not None
    return re.match("^" + _domain_regex(d) + "$", host) is not None


def _domain_regex(d: str) -> str:
    labels = d.split(".")
    out = []
    for lab in labels:
        if lab == "*":
            out.append("[^.]+")
        else:
            out.append("[^.]*".join(re.escape(p) for p in lab.split("*")))
    return r"\.".join(out)


# --------------------------------------------------------------------------- MCP / tool names


def tool_name_matches(rule_tool: str, tool_name: str, kind: str) -> bool:
    """Match the tool-name part of a rule against a concrete tool name."""
    if "*" in rule_tool:
        if kind == "allow" and not re.match(r"^mcp__[^*]+__", rule_tool):
            return False  # unanchored allow globs are skipped by Claude Code
        return glob_to_regex(rule_tool).match(tool_name) is not None
    if rule_tool == tool_name:
        return True
    if rule_tool.startswith("mcp__") and tool_name.startswith(rule_tool + "__"):
        return True  # `mcp__server` covers every tool of the server
    return False
