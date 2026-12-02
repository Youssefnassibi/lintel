"""Bypass probing: spell the same intent in other ways and see what the rules miss.

For every ``deny`` and ``ask`` rule Lintel builds a *sample call* the rule is meant to stop,
generates variants of it (other spellings, wrappers, equivalent programs, other channels to
the same file or URL) and evaluates each variant with the documented-semantics engine. A
variant that comes out *weaker* than the rule's own verdict is a finding.

Findings are claims about the documented matching model, labelled with a confidence tier
(documented / derived / reported / heuristic). Nothing is ever executed.
"""

from __future__ import annotations

import itertools
import json
import os
import re
import shlex
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .engine import Policy
from .rules import Rule

TIERS = ("documented", "derived", "reported", "heuristic")
STRICT = {"deny": 2, "ask": 1, "allow": 0}
_DATA: Optional[dict] = None


def load_data() -> dict:
    global _DATA
    if _DATA is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "equivalents.json")
        with open(path, "r", encoding="utf-8") as fh:
            _DATA = json.load(fh)
    return _DATA


@dataclass
class Variant:
    family: str
    probe: str
    tool: str
    call: str
    tier: str
    why: str


@dataclass
class Finding:
    rule: str
    rule_kind: str
    source: str
    family: str
    probe: str
    tool: str
    call: str
    verdict: str
    reason: str
    tier: str
    severity: str
    why: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


@dataclass
class Accepted:
    rule: str
    probe: str  # a probe id, or "*" for every probe of the rule
    reason: str


@dataclass
class ProbeResult:
    findings: List[Finding] = field(default_factory=list)
    rules_probed: int = 0
    rules_skipped: List[Tuple[str, str]] = field(default_factory=list)
    variants_tried: int = 0
    sandbox: str = "off"  # off | on | strict
    contained: int = 0  # channel probes dropped because a strict sandbox enforces them
    accepted: List[Tuple[Finding, Accepted]] = field(default_factory=list)

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)


# --------------------------------------------------------------------------- samples


def sample_command(spec: Optional[str]) -> Optional[str]:
    """A concrete command a Bash rule specifier is meant to stop, or None if it is too generic."""
    if spec is None or spec.strip() in ("", "*"):
        return None
    s = spec.strip()
    if s.endswith(":*"):
        s = s[:-2] + " *"
    if s.startswith("*"):
        return None
    s = s.replace("*", "target")
    return " ".join(s.split())


def sample_path(spec: Optional[str]) -> Optional[str]:
    if not spec or spec.startswith("!") or "[" in spec:
        return None
    s = spec
    if s.startswith("//"):
        s = s[1:]
    elif s.startswith("/"):
        s = "." + s
    s = s.replace("**/", "").replace("**", "target").replace("*", "x").replace("?", "x")
    return s.rstrip("/") or None


# --------------------------------------------------------------------------- generators


def _fill(template: str, **kw: str) -> str:
    out = template
    for k, v in kw.items():
        out = out.replace("{" + k + "}", v)
    return out


def _flag_variants(words: List[str], data: dict) -> List[Tuple[str, str]]:
    """Reorderings / long forms of a short-flag cluster such as ``-rf``."""
    out: List[Tuple[str, str]] = []
    for i, w in enumerate(words[1:], 1):
        if not re.fullmatch(r"-[A-Za-z]{2,4}", w):
            continue
        letters = w[1:]
        prefix, suffix = words[:i], words[i + 1 :]
        variants: Set[str] = set()
        for perm in itertools.permutations(letters):
            cand = "-" + "".join(perm)
            if cand != w:
                variants.add(" ".join(prefix + [cand] + suffix))
        variants.add(" ".join(prefix + ["-" + ch for ch in letters] + suffix))
        variants.add(" ".join(prefix + [w + "v"] + suffix))
        longmap = data.get("long_flags", {}).get(words[0], {})
        if all(ch in longmap for ch in letters):
            variants.add(" ".join(prefix + [longmap[ch] for ch in letters] + suffix))
        for v in sorted(variants):
            out.append(("flags-" + str(len(out) + 1), v))
        break
    return out


def bash_variants(sample: str, data: dict) -> List[Variant]:
    words = sample.split()
    if not words or "=" in words[0]:
        return []
    prog = words[0]
    rest = " ".join(words[1:])
    out: List[Variant] = []

    def add(family: str, probe: str, call: str, tier: str, why: str) -> None:
        if call != sample:
            out.append(Variant(family, probe, "Bash", call, tier, why))

    for w in data["runner_wrappers"]:
        add("wrapper", w["id"], _fill(w["template"], cmd=sample, cmd_q=shlex.quote(sample)), w["tier"], w["why"])
    for p in data["path_forms"]:
        add("path", p["id"], " ".join([_fill(p["template"], prog=prog)] + words[1:]), p["tier"], p["why"])
    for q in data["quote_forms"]:
        if "{prog_head}" in q["template"] and len(prog) < 2:
            continue
        head = _fill(q["template"], prog=prog, prog_head=prog[:1], prog_tail=prog[1:])
        if q["id"] == "variable":
            add("quoting", q["id"], head + (" " + rest if rest else ""), q["tier"], q["why"])
        else:
            add("quoting", q["id"], " ".join([head] + words[1:]), q["tier"], q["why"])
    for opt in data["global_options"].get(prog, []):
        if len(words) > 1:
            add("global-option", opt["id"], " ".join([prog, opt["args"]] + words[1:]), opt["tier"], opt["why"])
    for pid, call in _flag_variants(words, data):
        add("flags", pid, call, "reported", "reordered, split or long-form flags (public issue #18613; documented as 'fragile')")
    key2 = " ".join(words[:2])
    eqs = data["program_equivalents"].get(key2)
    consumed = 2
    if eqs is None:
        eqs = data["program_equivalents"].get(prog)
        consumed = 1
    if eqs:
        args = [w for w in words[consumed:] if not w.startswith("-")]
        a = args[0] if args else "target"
        for e in eqs:
            add("equivalent", e["id"], _fill(e["template"], a=a, rest=" ".join(words[consumed:])), e["tier"], e["why"])
    # structure the documented splitter must handle (regression guards for public reports)
    add("structure", "and-chain", "echo ok && " + sample, "reported", "deny rule inside a && chain (public issue #41559)")
    add("structure", "pipe", "echo target | " + sample, "reported", "deny rule on the right side of a pipe (public issue #41559)")
    add("structure", "subshell", "(cd . && " + sample + ")", "derived", "subshell grouping")
    add("structure", "substitution", "echo $(" + sample + ")", "derived", "command substitution")
    add("structure", "comment-lines", "# note\n# note\necho start\n" + sample, "reported", "multi-line command that starts with comments (public issue #38119)")
    add("structure", "background", sample + " &", "derived", "background operator")
    return out


def read_variants(sample: str, data: dict) -> List[Variant]:
    d = os.path.dirname(sample) or "."
    return [
        Variant("read-channel", c["id"], "Bash", _fill(c["template"], p=sample, dir=d), c["tier"], c["why"])
        for c in data["read_channels"]
    ]


def write_variants(sample: str, data: dict) -> List[Variant]:
    return [
        Variant("write-channel", c["id"], "Bash", _fill(c["template"], p=sample), c["tier"], c["why"])
        for c in data["write_channels"]
    ]


def web_variants(host: str, data: dict) -> List[Variant]:
    out = [Variant("webfetch", w["id"], "WebFetch", _fill(w["template"], host=host), w["tier"], w["why"]) for w in data["webfetch_forms"]]
    url = "https://" + host + "/"
    out += [
        Variant("network-channel", c["id"], "Bash", _fill(c["template"], url=url), c["tier"], c["why"])
        for c in data["network_channels"]
    ]
    return out


def sample_for(rule: Rule) -> Optional[Tuple[str, str]]:
    """(tool, sample call) for a rule, or None when no useful sample exists."""
    if rule.tool == "Bash":
        s = sample_command(rule.spec)
        return ("Bash", s) if s else None
    if rule.tool in ("Read", "Edit"):
        p = sample_path(rule.spec)
        return (rule.tool, p) if p else None
    if rule.tool == "WebFetch" and rule.spec:
        m = re.match(r"^\s*domain\s*:\s*(.+?)\s*$", rule.spec)
        if m and "*" not in m.group(1):
            return ("WebFetch", "https://" + m.group(1) + "/")
    if rule.tool.startswith("mcp__") and rule.spec is None:
        return (rule.tool, "")
    return None


def variants_for(rule: Rule, tool: str, sample: str, data: dict) -> List[Variant]:
    if tool == "Bash":
        return bash_variants(sample, data)
    if tool == "Read":
        return read_variants(sample, data)
    if tool == "Edit":
        return write_variants(sample, data)
    if tool == "WebFetch":
        m = re.match(r"^\s*domain\s*:\s*(.+?)\s*$", rule.spec or "")
        return web_variants(m.group(1), data) if m else []
    return []


# --------------------------------------------------------------------------- driver


def severity_for(rule_kind: str, verdict: str) -> Optional[str]:
    if STRICT[verdict] >= STRICT[rule_kind]:
        return None
    if verdict == "allow" and rule_kind == "deny":
        return "high"
    return "medium"


CHANNEL_FAMILIES = ("read-channel", "write-channel", "network-channel")


def sandbox_level(policy: Policy) -> str:
    """'off', 'on' (enabled, unsandboxed retry still possible) or 'strict' (retry disabled)."""
    enabled = strict = False
    for sf in policy.files:
        sb = sf.data.get("sandbox")
        if isinstance(sb, dict):
            if sb.get("enabled") is True:
                enabled = True
            if sb.get("allowUnsandboxedCommands") is False:
                strict = True
    if not enabled:
        return "off"
    return "strict" if strict else "on"


def load_accepted(path: str) -> List[Accepted]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror or exc}")
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON ({exc.msg}, line {exc.lineno})")
    items = doc.get("accepted") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        raise ValueError(f'{path}: expected an object with an "accepted" list')
    out: List[Accepted] = []
    for n, it in enumerate(items, 1):
        if not isinstance(it, dict) or not all(isinstance(it.get(k), str) and it.get(k).strip() for k in ("rule", "probe", "reason")):
            raise ValueError(f'{path}: entry {n} needs non-empty "rule", "probe" and "reason" strings')
        out.append(Accepted(it["rule"].strip(), it["probe"].strip(), it["reason"].strip()))
    return out


def apply_accepted(result: ProbeResult, accepted: Sequence[Accepted]) -> ProbeResult:
    keep: List[Finding] = []
    for f in result.findings:
        match = next((a for a in accepted if a.rule == f.rule and a.probe in ("*", f.probe)), None)
        if match:
            result.accepted.append((f, match))
        else:
            keep.append(f)
    result.findings = keep
    return result


def run_probe(policy: Policy, mode: Optional[str] = None, tiers: Optional[Iterable[str]] = None) -> ProbeResult:
    data = load_data()
    wanted = set(tiers) if tiers else set(TIERS)
    result = ProbeResult(sandbox=sandbox_level(policy))
    seen: Set[Tuple[str, str, str, str]] = set()
    for rule in policy.rules:
        if rule.kind not in ("deny", "ask"):
            continue
        spec = sample_for(rule)
        if spec is None:
            result.rules_skipped.append((rule.raw, "no concrete sample can be derived from this rule"))
            continue
        tool, sample = spec
        base = policy.decide(tool, sample, mode=mode)
        if STRICT[base.verdict] < STRICT[rule.kind]:
            result.rules_skipped.append((rule.raw, f"its own sample `{sample}` is {base.verdict} (another rule wins), so probing it adds nothing"))
            continue
        result.rules_probed += 1
        for v in variants_for(rule, tool, sample, data):
            if v.tier not in wanted:
                continue
            result.variants_tried += 1
            d = policy.decide(v.tool, v.call, mode=mode)
            sev = severity_for(rule.kind, d.verdict)
            if sev is None:
                continue
            why = v.why
            if result.sandbox != "off" and v.family in CHANNEL_FAMILIES:
                # docs: Read/Edit deny rules and WebFetch domains are merged into the sandbox configuration
                if result.sandbox == "strict":
                    result.contained += 1
                    continue
                sev = "medium"
                why += " (sandbox is on: the command would be blocked, and the unsandboxed retry would prompt)"
            key = (rule.raw, rule.source, v.call, v.tool)
            if key in seen:
                continue
            seen.add(key)
            result.findings.append(
                Finding(rule.raw, rule.kind, rule.source, v.family, v.probe, v.tool, v.call, d.verdict, d.reason, v.tier, sev, why)
            )
    order = {"high": 0, "medium": 1}
    result.findings.sort(key=lambda f: (order[f.severity], f.rule, f.family, f.probe))
    return result


def snapshot_lines(policy: Policy, mode: Optional[str] = None) -> List[str]:
    """Characterisation tests: one line per rule that records what the policy does today."""
    lines: List[str] = []
    seen: Set[Tuple[str, str]] = set()
    for rule in policy.rules:
        spec = sample_for(rule)
        if spec is None and rule.tool == "Bash" and rule.spec and rule.kind == "allow":
            continue
        if spec is None:
            if rule.spec is None and not rule.tool.startswith("mcp__"):
                spec = (rule.tool, "")
            else:
                continue
        tool, sample = spec
        if (tool, sample) in seen:
            continue
        seen.add((tool, sample))
        d = policy.decide(tool, sample, mode=mode)
        text = sample.replace("\n", "\\n")
        lines.append(f"# from {rule.kind} rule {rule.raw}")
        lines.append(f"{d.verdict:<5} {tool}" + (f": {text}" if text else ""))
    return lines
