"""The permission decision engine.

``Policy.decide(tool, value)`` answers the question "what would Claude Code do with this
tool call?" using only the semantics documented at
https://code.claude.com/docs/en/permissions (see docs/MODEL.md for the exact scope and the
known approximations). It never executes anything.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .matchers import (
    PathPattern,
    bash_spec_matches,
    domain_matches,
    glob_to_regex,
    hostname_of,
    normalize_path,
    tool_name_matches,
)
from .readonly import is_read_only, program_and_args
from .rules import Problem, Rule, SettingsFile, collect
from .shellparse import Parsed, Sub, match_candidates, parse_command, strip_wrappers

READ_TOOLS = ("Read", "Grep", "Glob")
EDIT_TOOLS = ("Edit", "Write", "NotebookEdit", "MultiEdit")
MODES = ("default", "acceptEdits", "plan", "dontAsk", "bypassPermissions")
ACCEPT_EDITS_PROGS = frozenset({"mkdir", "touch", "mv", "cp"})
_WRITE_OPS = (">", ">>", ">|", "&>", "&>>")


@dataclass
class Decision:
    verdict: str  # allow | ask | deny
    reason: str
    rule: Optional[Rule] = None
    trace: List[str] = field(default_factory=list)
    default: bool = False  # True when no rule decided and the permission mode did

    @property
    def blocked(self) -> bool:
        return self.verdict == "deny"


@dataclass
class Effect:
    op: str  # read | write
    path: str
    via: str
    force_ask: bool = False


def describe(rule: Rule) -> str:
    return f"{rule.raw}  [{rule.source}: {rule.kind}[{rule.order}]]"


def _positional(args: Sequence[str], value_opts: Sequence[str] = ()) -> List[str]:
    out: List[str] = []
    skip = end_opts = False
    for a in args:
        if skip:
            skip = False
            continue
        if end_opts:
            out.append(a)
            continue
        if a == "--":
            end_opts = True
            continue
        if a in value_opts:
            skip = True
            continue
        if a.startswith("-") and a != "-":
            continue
        out.append(a)
    return out


def file_effects(sub: Sub) -> List[Effect]:
    """Files a sub-command reads/writes, for the commands the docs say Claude Code recognises."""
    effects: List[Effect] = []
    k = strip_wrappers(sub.tokens, for_allow=False)
    prog = sub.tokens[k].value if k < len(sub.tokens) else ""
    args = [t.value for t in sub.tokens[k + 1 :]]
    if prog == "cat":
        effects += [Effect("read", a, "cat") for a in _positional(args)]
    elif prog in ("head", "tail"):
        effects += [Effect("read", a, prog) for a in _positional(args, ("-n", "-c"))]
    elif prog == "sed":
        scripted = any(a in ("-e", "-f", "--expression", "--file") or a.startswith("--expression=") for a in args)
        pos = _positional(args, ("-e", "-f", "--expression", "--file"))
        files = pos if scripted else pos[1:]
        in_place = any(a == "--in-place" or a.startswith("--in-place=") or re.match(r"^-[a-zA-Z]*i", a) for a in args if not a.startswith("--") or a.startswith("--in-place"))
        for f in files:
            effects.append(Effect("write" if in_place else "read", f, "sed -i" if in_place else "sed"))
    elif prog == "tee":
        effects += [Effect("write", a, "tee") for a in _positional(args)]
    for r in sub.redirects:
        tgt = r.target
        if not tgt or tgt.startswith("/dev/") or r.op in ("<<", "<<<", "<<-"):
            continue
        if r.op in _WRITE_OPS:
            effects.append(Effect("write", tgt, f"redirect {r.op}", force_ask=tgt.startswith("~") or bool(re.search(r"[*?\[]", tgt))))
        elif r.op == "<":
            effects.append(Effect("read", tgt, "redirect <"))
    return effects


class Policy:
    def __init__(
        self,
        rules: Sequence[Rule],
        cwd: str,
        home: Optional[str] = None,
        default_mode: str = "default",
        additional_dirs: Sequence[str] = (),
        follow_symlinks: bool = True,
        problems: Sequence[Problem] = (),
        files: Sequence[SettingsFile] = (),
    ):
        self.rules: List[Rule] = list(rules)
        self.cwd = os.path.abspath(cwd).rstrip("/") or "/"
        self.home = (home or os.path.expanduser("~")).rstrip("/") or "/"
        self.default_mode = default_mode if default_mode in MODES else "default"
        self.additional_dirs = [normalize_path(d, self.cwd, self.home) for d in additional_dirs]
        self.follow_symlinks = follow_symlinks
        self.problems = list(problems)
        self.files = list(files)
        self._pp_cache: Dict[Tuple[str, str, str], PathPattern] = {}

    # ------------------------------------------------------------------ construction

    @classmethod
    def from_files(cls, files: Sequence[SettingsFile], cwd: str, home: Optional[str] = None, mode: Optional[str] = None) -> "Policy":
        rules, problems = collect(list(files))
        default_mode = "default"
        extra: List[str] = []
        for sf in files:  # later files (local) override earlier ones for defaultMode
            perms = sf.permissions
            if isinstance(perms.get("defaultMode"), str):
                default_mode = perms["defaultMode"]
            dirs = perms.get("additionalDirectories")
            if isinstance(dirs, list):
                extra += [d for d in dirs if isinstance(d, str)]
        return cls(rules, cwd, home, mode or default_mode, extra, problems=problems, files=files)

    # ------------------------------------------------------------------ helpers

    def _rules(self, kind: str) -> List[Rule]:
        return [r for r in self.rules if r.kind == kind]

    @staticmethod
    def _applies(r: Rule, tool: str) -> bool:
        rt = r.tool
        if rt == tool:
            return True
        if rt == "Edit" and tool in EDIT_TOOLS:
            return True
        if rt == "Read" and tool in READ_TOOLS:
            return True
        if rt == "Read" and r.kind == "deny" and tool in ("Edit", "Write", "MultiEdit"):
            return True  # docs: a Read deny rule also blocks Edit and Write on the same path
        if "*" in rt or rt.startswith("mcp__"):
            return tool_name_matches(rt, tool, r.kind)
        return False

    def _pp(self, r: Rule) -> PathPattern:
        key = (r.spec or "", r.kind, r.anchor)
        pp = self._pp_cache.get(key)
        if pp is None:
            pp = PathPattern(r.spec or "", r.kind, self.cwd, self.home, r.anchor)
            self._pp_cache[key] = pp
        return pp

    def targets_of(self, path: str) -> List[str]:
        p = normalize_path(path, self.cwd, self.home)
        out = [p]
        if self.follow_symlinks:
            try:
                real = os.path.realpath(p)
            except OSError:
                real = p
            if real != p:
                out.append(real)
        return out

    def _inside_allowed_dirs(self, p: str) -> bool:
        for base in [self.cwd] + self.additional_dirs:
            if p == base or p.startswith(base.rstrip("/") + "/"):
                return True
        return False

    def _path_hit(self, kind: str, tool: str, targets: List[str]) -> Optional[Rule]:
        by_source: Dict[str, List[Rule]] = {}
        for r in self._rules(kind):
            if not self._applies(r, tool):
                continue
            if r.spec is not None and r.tool not in ("Read", "Edit"):
                continue  # Write(path)/Grep(path)/Glob(path) rules never match (docs)
            by_source.setdefault(r.source, []).append(r)
        for rules in by_source.values():  # docs: a `!` carve-out reaches only rules from the same source
            matched: List[Tuple[Rule, Optional[PathPattern]]] = []
            positives: List[PathPattern] = []
            for r in rules:
                if r.spec is None:
                    matched.append((r, None))
                    continue
                pp = self._pp(r)
                if pp.negated:
                    if kind == "allow":
                        continue  # docs: only deny and ask patterns can be negations
                    if any(pp.matches(t) for t in targets):
                        reopens_blocked_dir = any(p.blocks_whole_dir_of(t) for p in positives for t in targets)
                        if not reopens_blocked_dir:
                            matched = [(mr, mp) for (mr, mp) in matched if mp is None or not mp.relative]
                    continue
                positives.append(pp)
                ok = all(pp.matches(t) for t in targets) if kind == "allow" else any(pp.matches(t) for t in targets)
                if ok:
                    matched.append((r, pp))
            if matched:
                return matched[0][0]
        return None

    # ------------------------------------------------------------------ public API

    def decide(self, tool: str, value: str = "", params: Optional[Dict[str, str]] = None, mode: Optional[str] = None) -> Decision:
        mode = mode or self.default_mode
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; expected one of {', '.join(MODES)}")
        params = params or {}
        if tool == "Bash":
            d = self._bash(value, mode)
        elif tool in READ_TOOLS or tool in EDIT_TOOLS:
            d = self._pathtool(tool, value, mode)
        elif tool == "WebFetch":
            d = self._webfetch(value, mode)
        else:
            d = self._generic(tool, value, params, mode)
        return self._apply_mode(d, mode)

    # ------------------------------------------------------------------ modes

    @staticmethod
    def _apply_mode(d: Decision, mode: str) -> Decision:
        """Apply the permission mode to a decision.

        dontAsk turns every would-be prompt into a denial. bypassPermissions only skips the
        prompts that came from *no rule matching*; the documentation does not say that an
        explicit ``ask`` rule is skipped, so Lintel keeps it (see docs/MODEL.md).
        """
        if d.verdict == "ask" and d.default:
            if mode == "dontAsk":
                return Decision("deny", "dontAsk mode auto-denies calls that would prompt", None, d.trace, True)
            if mode == "bypassPermissions":
                return Decision("allow", "bypassPermissions mode skips the prompt", None, d.trace, True)
        elif d.verdict == "ask" and d.rule is not None and mode == "dontAsk":
            return Decision("deny", f"{d.reason}; dontAsk mode denies instead of prompting", d.rule, d.trace)
        return d

    @staticmethod
    def _default(why: str, trace: List[str]) -> Decision:
        return Decision("ask", why, None, trace, True)

    # ------------------------------------------------------------------ Bash

    def _bash_rule_hit(self, kind: str, cmd: str, parsed: Parsed) -> Optional[Tuple[Rule, str]]:
        full = {cmd.strip(), " ".join(cmd.split())}
        for r in self._rules(kind):
            if not self._applies(r, "Bash"):
                continue
            if r.spec is None or r.spec == "*":
                return r, "tool-level rule"
            for sub in parsed.subs:
                for c in match_candidates(sub, for_allow=False):
                    if bash_spec_matches(r.spec, c):
                        return r, c
            for f in full:
                if bash_spec_matches(r.spec, f):
                    return r, f
        return None

    def _allow_rule_for(self, sub: Sub) -> Optional[Rule]:
        for r in self._rules("allow"):
            if r.tool != "Bash" or r.spec is None:
                continue
            for c in match_candidates(sub, for_allow=True):
                if bash_spec_matches(r.spec, c):
                    return r
        return None

    def _effect_rule_hit(self, kind: str, eff: Effect) -> Optional[Rule]:
        tool = "Edit" if eff.op == "write" else "Read"
        return self._path_hit(kind, tool, self.targets_of(eff.path))

    def _effect_approved(self, eff: Effect, mode: str) -> bool:
        if eff.force_ask:
            return False
        targets = self.targets_of(eff.path)
        if eff.op == "write":
            if self._path_hit("allow", "Edit", targets) is not None:
                return True
            return mode == "acceptEdits" and all(self._inside_allowed_dirs(t) for t in targets)
        if self._path_hit("allow", "Read", targets) is not None:
            return True
        return all(self._inside_allowed_dirs(t) for t in targets)

    def _bash(self, cmd: str, mode: str) -> Decision:
        parsed = parse_command(cmd)
        tr: List[str] = []
        tr.append(f"split into {len(parsed.subs)} sub-command(s)" + ("" if parsed.parseable else f" - not fully parseable ({'; '.join(parsed.notes)})"))
        for i, s in enumerate(parsed.subs, 1):
            tr.append(f"  {i}. {s.text}" + ("   (nested)" if s.nested else ""))
        effects: List[Effect] = [e for s in parsed.subs for e in file_effects(s)]
        for kind in ("deny", "ask"):
            hit = self._bash_rule_hit(kind, cmd, parsed)
            if hit:
                r, c = hit
                return Decision(kind, f"{kind} rule {r.raw} matched `{c}`" if c != "tool-level rule" else f"{kind} rule {r.raw} applies to the whole tool", r, tr)
            for e in effects:
                r = self._effect_rule_hit(kind, e)
                if r:
                    what = "Read" if e.op == "read" else "Edit"
                    return Decision(kind, f"{kind} rule {r.raw} ({what}) covers `{e.path}` touched by {e.via}", r, tr)
        bare = next((r for r in self._rules("allow") if self._applies(r, "Bash") and r.tool == "Bash" and r.spec in (None, "*")), None)
        if bare:
            return Decision("allow", f"allow rule {bare.raw} approves every Bash command", bare, tr)
        if parsed.parseable and parsed.subs:
            used: Optional[Rule] = None
            ok = True
            for s in parsed.subs:
                r = self._allow_rule_for(s)
                if r is not None:
                    used = used or r
                elif is_read_only(s):
                    tr.append(f"  `{s.text}` is a built-in read-only command")
                else:
                    ok = False
                    tr.append(f"  `{s.text}` matches no allow rule")
                    break
            if ok:
                if all(self._effect_approved(e, mode) for e in effects):
                    why = f"allow rule {used.raw}" if used else "every sub-command is a built-in read-only command"
                    return Decision("allow", why, used, tr)
                tr.append("  a redirection / file target needs approval")
        elif not parsed.parseable:
            tr.append("  command could not be fully parsed: allow rules do not apply")
        if mode == "acceptEdits" and parsed.parseable and parsed.subs and self._accept_edits_bash(parsed):
            return Decision("allow", "acceptEdits mode auto-approves mkdir/touch/mv/cp inside the working directory", None, tr, True)
        return self._default("no rule matched; Claude Code would prompt", tr)

    def _accept_edits_bash(self, parsed: Parsed) -> bool:
        for s in parsed.subs:
            prog, args, _ = program_and_args(s)
            if prog not in ACCEPT_EDITS_PROGS:
                return False
            for a in _positional(args):
                if not self._inside_allowed_dirs(normalize_path(a, self.cwd, self.home)):
                    return False
        return True

    # ------------------------------------------------------------------ file tools

    def _pathtool(self, tool: str, path: str, mode: str) -> Decision:
        targets = self.targets_of(path) if path else [self.cwd]
        tr = [f"target: {' -> '.join(targets)}"]
        for kind in ("deny", "ask"):
            r = self._path_hit(kind, tool, targets)
            if r:
                return Decision(kind, f"{kind} rule {r.raw} matched {targets[-1]}", r, tr)
        r = self._path_hit("allow", tool, targets)
        if r:
            return Decision("allow", f"allow rule {r.raw} matched {targets[-1]}", r, tr)
        inside = all(self._inside_allowed_dirs(t) for t in targets)
        if tool in READ_TOOLS and inside:
            return Decision("allow", "reads inside the working directory need no approval", None, tr, True)
        if tool in EDIT_TOOLS and mode == "acceptEdits" and inside:
            return Decision("allow", "acceptEdits mode auto-approves edits inside the working directory", None, tr, True)
        return self._default("no rule matched; Claude Code would prompt" + ("" if inside else " (outside the working directories)"), tr)

    # ------------------------------------------------------------------ WebFetch & others

    def _webfetch(self, url: str, mode: str) -> Decision:
        host = hostname_of(url)
        tr = [f"host: {host or '(none)'}"]
        for kind in ("deny", "ask", "allow"):
            for r in self._rules(kind):
                if not self._applies(r, "WebFetch"):
                    continue
                if r.spec is None:
                    return Decision(kind, f"{kind} rule {r.raw} applies to every fetch", r, tr)
                m = re.match(r"^\s*domain\s*:\s*(.*?)\s*$", r.spec)
                if m and host and domain_matches(m.group(1), host):
                    return Decision(kind, f"{kind} rule {r.raw} matched host {host}", r, tr)
        return self._default("no rule matched; Claude Code would prompt (pre-approved documentation domains are not modelled)", tr)

    def _generic(self, tool: str, value: str, params: Dict[str, str], mode: str) -> Decision:
        tr: List[str] = []
        for kind in ("deny", "ask", "allow"):
            for r in self._rules(kind):
                if not self._applies(r, tool):
                    continue
                if r.spec is None:
                    return Decision(kind, f"{kind} rule {r.raw} applies to the whole tool", r, tr)
                m = re.match(r"^\s*([A-Za-z_]\w*)\s*:\s*(.*?)\s*$", r.spec)
                if m and kind in ("deny", "ask") and m.group(1) in params:
                    if glob_to_regex(m.group(2)).match(str(params[m.group(1)])):
                        return Decision(kind, f"{kind} rule {r.raw} matched parameter {m.group(1)}", r, tr)
                    continue
                if value and glob_to_regex(r.spec).match(value):
                    return Decision(kind, f"{kind} rule {r.raw} matched `{value}`", r, tr)
        return self._default("no rule matched; Claude Code would prompt", tr)
