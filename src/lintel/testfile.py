"""The Lintel policy test language.

One expectation per line::

    # comment
    mode acceptEdits            # applies to the lines below
    deny   Bash: rm -rf build/
    allow  Bash: npm run build
    ask    Bash: git clean -f
    deny   Read: .env
    deny   WebFetch: https://evil.example/x
    deny   mcp__github__delete_repo
    not-allow Bash: curl https://example.com

``\\n`` inside an input stands for a newline, so multi-line commands fit on one line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

from .engine import MODES, Decision, Policy

EXPECTATIONS = ("allow", "ask", "deny", "not-allow")


class PolicyFileError(Exception):
    pass


@dataclass
class Case:
    expect: str
    tool: str
    value: str
    mode: Optional[str]
    line: int
    source: str


@dataclass
class CaseResult:
    case: Case
    decision: Decision
    passed: bool


@dataclass
class CaseReport:
    results: List[CaseResult] = field(default_factory=list)

    @property
    def failed(self) -> List[CaseResult]:
        return [r for r in self.results if not r.passed]

    @property
    def ok(self) -> bool:
        return not self.failed


_LINE = re.compile(r"^(?P<expect>[A-Za-z-]+)\s+(?P<tool>[^\s:]+)\s*(?::\s?(?P<value>.*))?$")


def parse(text: str, source: str = "<tests>") -> List[Case]:
    cases: List[Case] = []
    mode: Optional[str] = None
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("mode ") or line.startswith("mode:"):
            name = line[4:].lstrip(": ").strip()
            if name not in MODES:
                raise PolicyFileError(f"{source}:{n}: unknown mode {name!r} (expected one of {', '.join(MODES)})")
            mode = name
            continue
        m = _LINE.match(line)
        if not m:
            raise PolicyFileError(f"{source}:{n}: cannot parse {line!r}; expected `<expect> <Tool>[: <input>]`")
        expect = m.group("expect").lower()
        if expect not in EXPECTATIONS:
            raise PolicyFileError(f"{source}:{n}: unknown expectation {expect!r} (expected one of {', '.join(EXPECTATIONS)})")
        value = (m.group("value") or "").replace("\\n", "\n")
        cases.append(Case(expect, m.group("tool"), value, mode, n, source))
    return cases


def run(policy: Policy, cases: List[Case], default_mode: Optional[str] = None) -> CaseReport:
    report = CaseReport()
    for case in cases:
        decision = policy.decide(case.tool, case.value, mode=case.mode or default_mode)
        if case.expect == "not-allow":
            ok = decision.verdict != "allow"
        else:
            ok = decision.verdict == case.expect
        report.results.append(CaseResult(case, decision, ok))
    return report
