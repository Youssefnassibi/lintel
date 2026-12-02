"""Static audit of a permission policy: mistakes, dead rules and dangerous allowances."""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional

from .engine import Policy
from .probe import STRICT, load_data, sample_for
from .rules import Rule

SEVERITIES = ("error", "warning", "info")
_ABS_ROOTS = ("etc", "usr", "home", "Users", "var", "opt", "tmp", "root", "private", "mnt", "bin", "sbin", "lib", "srv")


@dataclass
class Issue:
    id: str
    severity: str
    title: str
    detail: str
    fix: str
    tier: str  # documented | derived
    rule: str = ""
    source: str = ""

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


def _issue(rule: Optional[Rule], id_: str, sev: str, title: str, detail: str, fix: str, tier: str = "documented") -> Issue:
    return Issue(id_, sev, title, detail, fix, tier, rule.raw if rule else "", rule.source if rule else "")


def audit(policy: Policy) -> List[Issue]:
    data = load_data()
    issues: List[Issue] = []

    for p in policy.problems:
        issues.append(
            Issue("LNT001", "error", "Rule Claude Code cannot use", f"{p.raw!r} in {p.source} ({p.kind}): {p.reason}.",
                  "Fix or remove the entry.", "documented", str(p.raw), p.source)
        )

    interpreters = set(data["interpreters"])
    seen: Dict[tuple, Rule] = {}
    for r in policy.rules:
        key = (r.kind, r.raw)
        if key in seen:
            issues.append(_issue(r, "LNT015", "info", "Duplicate rule", f"{r.raw} is already a {r.kind} rule in {seen[key].source}.", "Remove the duplicate."))
        else:
            seen[key] = r

        if r.tool == "Bash" and r.kind == "allow" and (r.spec is None or r.spec.strip() == "*"):
            issues.append(_issue(r, "LNT002", "error", "Allow rule approves every shell command",
                                 "A bare `Bash` or `Bash(*)` allow rule approves any command that no deny or ask rule matches.",
                                 "Replace it with specific prefixes such as `Bash(npm run *)`."))
        if r.tool == "Bash" and r.spec and ":*" in r.spec and not r.spec.endswith(":*"):
            issues.append(_issue(r, "LNT003", "warning", "`:*` is only a wildcard at the end of a pattern",
                                 f"In {r.raw} the colon is a literal character, so the rule matches nothing useful.",
                                 "Use a space before `*` instead, for example `Bash(git * push)`."))
        if r.tool in ("Write", "Glob", "Grep") and r.spec is not None:
            fix = "Use `Edit(path)`." if r.tool == "Write" else "Use `Read(path)`."
            issues.append(_issue(r, "LNT004", "warning", f"`{r.tool}(path)` rules never match",
                                 f"{r.raw} is ignored: only Read and Edit path rules are evaluated.", fix))
        if r.tool in ("Read", "Edit") and r.spec and r.spec.lstrip("!").startswith("/") and not r.spec.lstrip("!").startswith("//"):
            first = r.spec.lstrip("!/").split("/")[0]
            if first in _ABS_ROOTS:
                issues.append(_issue(r, "LNT005", "warning", "Single leading `/` is not a filesystem path",
                                     f"{r.raw} is anchored at the settings file's directory, not at the filesystem root.",
                                     "Write `//" + r.spec.lstrip("!/") + "` for an absolute path."))
        if r.tool == "Bash" and r.kind == "allow" and r.spec:
            first = r.spec.split()[0].rstrip("*:")
            if first in interpreters and not r.spec.startswith("*"):
                sev = "error" if r.spec.split()[0].endswith("*") or r.spec.strip() in (first + " *", first + ":*") else "warning"
                issues.append(_issue(r, "LNT006", sev, f"Allow rule hands out `{first}`",
                                     f"`{first}` runs whatever it is given, so {r.raw} lets any command through without reaching your deny rules.",
                                     "Allow the concrete inner commands instead.", "derived"))
        if r.tool == "Bash" and r.kind in ("deny", "ask") and r.spec:
            words = r.spec.replace(":*", " *").split()
            if any(w.startswith("-") for w in words[1:]) or "://" in r.spec:
                issues.append(_issue(r, "LNT007", "warning", "Rule constrains arguments; the docs call this fragile",
                                     f"{r.raw} only matches that exact spelling; reordered flags, other URL forms or variables slip past it.",
                                     f"Stop the whole command: `Bash({words[0]} *)`, and enforce details with a sandbox or a PreToolUse hook."))
        if r.tool.startswith("mcp__") and r.kind == "allow" and "*" in r.tool and not re.match(r"^mcp__[^*]+__", r.tool):
            issues.append(_issue(r, "LNT012", "warning", "Allow rule Claude Code skips",
                                 f"{r.raw} is a glob that is not anchored to a server name, so allow matching ignores it.",
                                 "Name the server: `mcp__server` or `mcp__server__*`."))
        if r.tool == "WebFetch" and r.kind == "allow" and r.spec and r.spec.replace(" ", "") == "domain:*":
            issues.append(_issue(r, "LNT013", "warning", "`WebFetch(domain:*)` opens the sandbox network allowlist",
                                 "Besides approving every fetch, it lets sandboxed commands reach any host.",
                                 "Use bare `WebFetch` to skip fetch prompts without widening the sandbox."))

    # allow rules that can never take effect
    for r in policy.rules:
        if r.kind != "allow" or r.tool != "Bash":
            continue
        s = sample_for(r)
        if not s:
            continue
        d = policy.decide(s[0], s[1], mode="default")
        if d.verdict != "allow" and d.rule is not None and d.rule.kind in ("deny", "ask"):
            issues.append(_issue(r, "LNT008", "info", "Allow rule is overridden",
                                 f"{r.raw} is outranked by {d.rule.raw} ({d.rule.kind}) for the call `{s[1]}`; deny and ask rules win over allow.",
                                 "Remove it, or narrow the rule that overrides it."))

    # settings-level switches
    for sf in policy.files:
        perms = sf.permissions
        if perms.get("defaultMode") == "bypassPermissions":
            issues.append(Issue("LNT009", "warning", "Default mode skips permission prompts",
                                f"{sf.label} sets defaultMode to bypassPermissions: calls that no rule matches run without a prompt, so only your `deny` and `ask` rules stand between Claude and the action.",
                                "Prefer `default` or `acceptEdits`, and set `permissions.disableBypassPermissionsMode` to `disable`.",
                                "documented", "defaultMode", sf.label))
        dirs = perms.get("additionalDirectories")
        if isinstance(dirs, list):
            for d in dirs:
                if isinstance(d, str) and d.strip() in ("/", "~", "~/", "$HOME", policy.home):
                    issues.append(Issue("LNT011", "warning", "Very broad additional directory",
                                        f"additionalDirectories contains {d!r} in {sf.label}; every file below it becomes readable without a prompt.",
                                        "List only the project directories Claude really needs.", "documented", d, sf.label))

    if not any(r.kind == "deny" for r in policy.rules):
        issues.append(Issue("LNT014", "warning", "No deny rules", "Nothing is blocked; the only protection is the permission prompt.",
                            "Add deny rules for destructive commands and secret files, then run `lintel probe`.", "documented"))

    exposed = []
    for item in data["sensitive_paths"]:
        d = policy.decide("Read", item["sample"], mode="default")
        if d.verdict != "deny":
            exposed.append(item["spec"])
    if exposed:
        issues.append(Issue("LNT010", "warning", "Common secret locations are not denied",
                            "No Read deny rule covers: " + ", ".join(exposed) + ".",
                            "Add " + ", ".join(f'"Read({e})"' for e in exposed[:3]) + (", ..." if len(exposed) > 3 else "") + " to permissions.deny.", "derived"))

    order = {s: i for i, s in enumerate(SEVERITIES)}
    issues.sort(key=lambda i: (order[i.severity], i.id, i.rule))
    return issues
