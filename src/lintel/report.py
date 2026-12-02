"""Text, JSON and SARIF rendering. Output is plain ASCII so it survives any terminal."""

from __future__ import annotations

import json
import os
from typing import Dict, Iterable, List, Optional, Sequence

from . import __version__
from .audit import Issue
from .engine import Decision, Policy
from .probe import Finding, ProbeResult, load_data
from .rules import find_line
from .testfile import CaseReport

INFO_URI = "https://github.com/Youssefnassibi/lintel"
_COLORS = {"red": "31", "yellow": "33", "green": "32", "dim": "2", "bold": "1", "cyan": "36"}


class Painter:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: str, color: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{_COLORS[color]}m{text}\033[0m"


def want_color(stream, no_color_flag: bool) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def dumps(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------- check


def render_check(tool: str, value: str, d: Decision, fmt: str, explain: bool, paint: Painter) -> str:
    if fmt == "json":
        return dumps({"tool": tool, "input": value, "verdict": d.verdict, "reason": d.reason,
                      "rule": d.rule.raw if d.rule else None, "rule_source": d.rule.source if d.rule else None,
                      "decided_by_mode": d.default, "trace": d.trace})
    color = {"deny": "red", "ask": "yellow", "allow": "green"}[d.verdict]
    lines = [f"{paint(d.verdict.upper(), color)}  {tool}" + (f": {value}" if value else ""), f"  {d.reason}"]
    if d.rule is not None:
        lines.append(f"  rule: {d.rule.raw}  ({d.rule.source}, {d.rule.kind})")
    if explain and d.trace:
        lines.append("  trace:")
        lines += ["    " + t for t in d.trace]
    return "\n".join(lines)


# --------------------------------------------------------------------------- test


def render_test(rep: CaseReport, fmt: str, explain: bool, paint: Painter) -> str:
    if fmt == "json":
        return dumps({
            "passed": len(rep.results) - len(rep.failed), "failed": len(rep.failed),
            "results": [{"source": r.case.source, "line": r.case.line, "expect": r.case.expect, "tool": r.case.tool,
                         "input": r.case.value, "mode": r.case.mode, "verdict": r.decision.verdict, "ok": r.passed,
                         "reason": r.decision.reason} for r in rep.results]})
    out: List[str] = []
    for r in rep.results:
        c = r.case
        label = c.tool + (f": {c.value}" if c.value else "")
        label = label.replace("\n", "\\n")
        if r.passed:
            out.append(f"{paint('PASS', 'green')}  {c.source}:{c.line}  {c.expect:<9} {label}")
        else:
            out.append(f"{paint('FAIL', 'red')}  {c.source}:{c.line}  expected {c.expect}, got {r.decision.verdict}: {label}")
            out.append(f"        {r.decision.reason}")
            if explain:
                out += ["        " + t for t in r.decision.trace]
    total = len(rep.results)
    bad = len(rep.failed)
    summary = f"{total - bad} passed, {bad} failed, {total} total"
    out.append("")
    out.append(paint(summary, "red" if bad else "green"))
    return "\n".join(out)


# --------------------------------------------------------------------------- probe

_TIER_ORDER = {"documented": 0, "derived": 1, "reported": 2, "heuristic": 3}


def render_probe(res: ProbeResult, policy: Policy, mode: str, fmt: str, show_all: bool, per_rule: int, paint: Painter) -> str:
    if fmt == "json":
        return dumps({"mode": mode, "rules_probed": res.rules_probed, "variants_tried": res.variants_tried,
                      "high": res.count("high"), "medium": res.count("medium"),
                      "sandbox": res.sandbox, "contained_by_sandbox": res.contained,
                      "accepted": [{"rule": a.rule, "probe": f.probe, "call": f.call, "reason": a.reason} for f, a in res.accepted],
                      "skipped": [{"rule": r, "reason": why} for r, why in res.rules_skipped],
                      "findings": [f.to_dict() for f in res.findings]})
    lines = [f"Lintel probe: {res.rules_probed} rule(s) probed, {res.variants_tried} variants tried (mode: {mode})"]
    high, med = res.count("high"), res.count("medium")
    lines.append(f"  {paint(str(high) + ' silently allowed', 'red' if high else 'green')}, "
                 f"{paint(str(med) + ' would only prompt', 'yellow' if med else 'green')}")
    if res.sandbox != "off":
        note = f"  sandbox: {res.sandbox}"
        if res.sandbox == "strict":
            note += f" - {res.contained} file/network channel probe(s) contained by Read/Edit/WebFetch rules merged into the sandbox"
        else:
            note += " - channel findings are capped at 'prompt' (set sandbox.allowUnsandboxedCommands to false to treat them as contained)"
        lines.append(note)
    if res.accepted:
        lines.append(f"  {len(res.accepted)} finding(s) accepted via the accept file (reasons are in --format json)")
    by_rule: Dict[tuple, List[Finding]] = {}
    for f in res.findings:
        by_rule.setdefault((f.rule, f.rule_kind, f.source), []).append(f)
    prompt_only: List[str] = []
    for (rule, kind, source), items in by_rule.items():
        items.sort(key=lambda f: (0 if f.severity == "high" else 1, _TIER_ORDER.get(f.tier, 9), f.family, f.probe))
        shown = items if show_all else [f for f in items if f.severity == "high"] + [f for f in items if f.severity != "high"][:per_rule]
        if not shown:
            prompt_only.append(f"{rule} ({len(items)})")
            continue
        line = _line_for(policy, source, rule)
        lines.append("")
        lines.append(paint(f"{rule}", "bold") + f"  [{kind}, {source}{':' + str(line) if line else ''}]")
        for f in shown:
            tag = paint("HIGH  ", "red") if f.severity == "high" else paint("prompt", "yellow")
            call = f.call.replace("\n", "\\n")
            lines.append(f"  {tag} {f.tier:<10} {call}  -> {f.verdict}")
            lines.append(paint(f"         {f.why}", "dim"))
        hidden = len(items) - len(shown)
        if hidden > 0:
            lines.append(paint(f"  ... {hidden} more that would only prompt (use --all to list them)", "dim"))
    if prompt_only:
        lines.append("")
        lines.append(paint("Only prompt-level findings (use --all to list them): " + ", ".join(prompt_only), "dim"))
    if not res.findings:
        lines.append("")
        lines.append("No variant gets past your deny/ask rules in the documented model.")
    for rule, why in res.rules_skipped:
        lines.append(paint(f"skipped {rule}: {why}", "dim"))
    lines.append("")
    lines.append("Model-based result: Lintel simulates the documented matching rules and never runs a command.")
    lines.append("For a hard guarantee use a sandbox or a PreToolUse hook; deny rules are not a security boundary.")
    if any(r.tool == "Bash" and r.kind == "deny" for r in policy.rules):
        lines.append("Reported behaviour Lintel does not model (verify on your Claude Code version):")
        for d in load_data()["known_deviations"]:
            lines.append(f"  - {d['url']}")
    return "\n".join(lines)


def _line_for(policy: Policy, source: str, raw: str) -> int:
    for sf in policy.files:
        if sf.label == source:
            return find_line(sf.path, raw)
    return 0


def _path_for(policy: Policy, source: str) -> str:
    for sf in policy.files:
        if sf.label == source:
            try:
                return os.path.relpath(sf.path, policy.cwd) if sf.path.startswith(policy.cwd) else sf.path
            except ValueError:
                return sf.path
    return source


# --------------------------------------------------------------------------- audit


def render_audit(issues: Sequence[Issue], policy: Policy, fmt: str, paint: Painter) -> str:
    if fmt == "json":
        return dumps({"issues": [i.to_dict() for i in issues],
                      "errors": sum(1 for i in issues if i.severity == "error"),
                      "warnings": sum(1 for i in issues if i.severity == "warning"),
                      "infos": sum(1 for i in issues if i.severity == "info")})
    if not issues:
        return paint("No issues found.", "green")
    color = {"error": "red", "warning": "yellow", "info": "cyan"}
    lines: List[str] = []
    for i in issues:
        where = ""
        if i.rule:
            ln = _line_for(policy, i.source, i.rule)
            where = f"  [{i.source}{':' + str(ln) if ln else ''}]"
        lines.append(f"{paint(i.severity.upper(), color[i.severity])} {i.id}  {i.title}{where}")
        if i.rule:
            lines.append(f"    rule: {i.rule}")
        lines.append(f"    {i.detail}")
        lines.append(f"    fix: {i.fix}")
    e = sum(1 for i in issues if i.severity == "error")
    w = sum(1 for i in issues if i.severity == "warning")
    n = len(issues) - e - w
    lines.append("")
    lines.append(f"{e} error(s), {w} warning(s), {n} note(s)")
    return "\n".join(lines)


# --------------------------------------------------------------------------- SARIF


def sarif(policy: Policy, issues: Optional[Sequence[Issue]] = None, findings: Optional[Sequence[Finding]] = None) -> str:
    rules: Dict[str, dict] = {}
    results: List[dict] = []

    def location(source: str, raw: str) -> List[dict]:
        uri = _path_for(policy, source).replace(os.sep, "/")
        line = _line_for(policy, source, raw) or 1
        return [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]

    for i in issues or []:
        rules.setdefault(i.id, {"id": i.id, "name": i.title, "shortDescription": {"text": i.title}, "helpUri": INFO_URI + "/blob/main/docs/RULES.md"})
        res = {"ruleId": i.id, "level": {"error": "error", "warning": "warning", "info": "note"}[i.severity],
               "message": {"text": f"{i.title}. {i.detail} Fix: {i.fix}"}}
        if i.source:
            res["locations"] = location(i.source, i.rule)
        results.append(res)
    for f in findings or []:
        rid = "LNT-PROBE-" + f.family.upper()
        rules.setdefault(rid, {"id": rid, "name": "Bypass: " + f.family, "shortDescription": {"text": "A variant of a denied or ask-listed call is not covered"},
                               "helpUri": INFO_URI + "/blob/main/docs/MODEL.md"})
        results.append({"ruleId": rid, "level": "error" if f.severity == "high" else "warning",
                        "message": {"text": f"{f.rule} does not stop `{f.call}` -> {f.verdict} [{f.tier}]. {f.why}"},
                        "locations": location(f.source, f.rule)})
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "Lintel", "version": __version__, "informationUri": INFO_URI, "rules": list(rules.values())}},
                     "results": results}]}
    return dumps(doc)
