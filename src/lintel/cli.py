"""Command line interface: ``lintel test | check | probe | audit | init``."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional, Sequence

from . import __version__
from .audit import audit
from .engine import MODES, Policy
from .probe import TIERS, apply_accepted, load_accepted, run_probe, snapshot_lines
from .report import (Painter, render_audit, render_check, render_probe, render_test, sarif, want_color)
from .rules import SettingsError, discover, load_file
from .testfile import PolicyFileError, parse, run

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2


def _common() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    g = p.add_argument_group("policy source")
    g.add_argument("-s", "--settings", action="append", metavar="PATH",
                   help="settings file to load (repeatable; later files override earlier ones for defaultMode). "
                        "Default: .claude/settings.json and .claude/settings.local.json in --cwd")
    g.add_argument("--user", action="store_true", help="also load ~/.claude/settings.json and managed settings when found")
    g.add_argument("--cwd", metavar="DIR", help="project directory Claude Code would run in (default: current directory)")
    g.add_argument("--home", metavar="DIR", help="home directory used for ~ (default: $HOME)")
    p.add_argument("--mode", choices=MODES, help="permission mode to simulate (default: the policy's defaultMode, else 'default')")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    return p


def build_parser() -> argparse.ArgumentParser:
    common = _common()
    ap = argparse.ArgumentParser(prog="lintel", description="Unit tests, bypass probing and audits for AI coding-agent permission rules.")
    ap.add_argument("--version", action="version", version=f"lintel {__version__}")
    sub = ap.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    t = sub.add_parser("test", parents=[common], help="run a policy test file against your rules")
    t.add_argument("files", nargs="*", metavar="TESTFILE", help="policy test files (default: policy.lintel)")
    t.add_argument("--format", choices=("text", "json"), default="text")
    t.add_argument("--explain", action="store_true", help="show the decision trace of failing cases")

    c = sub.add_parser("check", parents=[common], help="show what your rules do with one tool call")
    c.add_argument("tool", help="tool name, for example Bash, Read, Edit, WebFetch or mcp__server__tool")
    c.add_argument("input", nargs="?", default="", help="command, path or URL")
    c.add_argument("--format", choices=("text", "json"), default="text")
    c.add_argument("--explain", action="store_true", help="print how the decision was reached")

    pr = sub.add_parser("probe", parents=[common], help="look for ways around your deny and ask rules")
    pr.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    pr.add_argument("--tier", action="append", choices=TIERS, help="only run probes of this confidence tier (repeatable)")
    pr.add_argument("--all", action="store_true", help="list every finding, not only the silently allowed ones and a sample of prompts")
    pr.add_argument("--per-rule", type=int, default=5, metavar="N", help="prompt-only findings shown per rule (default 5)")
    pr.add_argument("--accept", metavar="FILE",
                    help='JSON file of accepted risks: {"accepted": [{"rule": ..., "probe": ... or "*", "reason": ...}]} '
                         "(default: lintel-accept.json in --cwd when present)")
    pr.add_argument("--fail-on", choices=("high", "medium", "never"), default="high",
                    help="exit 1 when a finding of this severity or worse exists (default: high = silently allowed)")

    a = sub.add_parser("audit", parents=[common], help="static checks for mistakes and dangerous allowances")
    a.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    a.add_argument("--fail-on", choices=("error", "warning", "never"), default="error")

    i = sub.add_parser("init", parents=[common], help="write a snapshot test file that records what your policy does today")
    i.add_argument("-o", "--output", metavar="FILE", help="write to FILE instead of standard output")
    i.add_argument("--force", action="store_true", help="overwrite FILE if it exists")
    return ap


def load_policy(args: argparse.Namespace) -> Policy:
    cwd = os.path.abspath(args.cwd or os.getcwd())
    home = os.path.abspath(args.home or os.path.expanduser("~"))
    paths: List[str] = list(args.settings or [])
    if not paths:
        paths = discover(cwd, home, include_user=args.user)
    if not paths:
        raise SettingsError(f"no settings files found in {cwd}/.claude; pass --settings PATH")
    files = [load_file(p, cwd, home) for p in paths]
    return Policy.from_files(files, cwd, home, mode=args.mode)


def _fail(msg: str) -> int:
    print(f"lintel: error: {msg}", file=sys.stderr)
    return EXIT_USAGE


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    paint = Painter(want_color(sys.stdout, getattr(args, "no_color", False)))
    try:
        policy = load_policy(args)
        mode = policy.default_mode
        fmt = getattr(args, "format", "text")

        if args.command == "check":
            d = policy.decide(args.tool, args.input.replace("\\n", "\n"))
            print(render_check(args.tool, args.input, d, fmt, args.explain, paint))
            return EXIT_FAIL if d.verdict == "deny" else EXIT_OK

        if args.command == "test":
            files = args.files or (["policy.lintel"] if os.path.isfile("policy.lintel") else [])
            if not files:
                return _fail("no test file given and ./policy.lintel does not exist; create one with `lintel init -o policy.lintel`")
            cases = []
            for f in files:
                try:
                    with open(f, "r", encoding="utf-8") as fh:
                        cases += parse(fh.read(), f)
                except OSError as exc:
                    return _fail(f"cannot read {f}: {exc.strerror or exc}")
            if not cases:
                return _fail("the test file contains no test cases")
            rep = run(policy, cases, args.mode)
            print(render_test(rep, fmt, args.explain, paint))
            return EXIT_OK if rep.ok else EXIT_FAIL

        if args.command == "probe":
            res = run_probe(policy, args.mode, args.tier)
            accept_path = args.accept or (os.path.join(policy.cwd, "lintel-accept.json") if os.path.isfile(os.path.join(policy.cwd, "lintel-accept.json")) else None)
            if accept_path:
                apply_accepted(res, load_accepted(accept_path))
            effective = args.mode or mode
            if fmt == "sarif":
                print(sarif(policy, findings=res.findings))
            else:
                print(render_probe(res, policy, effective, fmt, args.all, max(args.per_rule, 0), paint))
            if args.fail_on == "never":
                return EXIT_OK
            bad = res.count("high") + (res.count("medium") if args.fail_on == "medium" else 0)
            return EXIT_FAIL if bad else EXIT_OK

        if args.command == "audit":
            issues = audit(policy)
            if fmt == "sarif":
                print(sarif(policy, issues=issues))
            else:
                print(render_audit(issues, policy, fmt, paint))
            if args.fail_on == "never":
                return EXIT_OK
            levels = ("error",) if args.fail_on == "error" else ("error", "warning")
            return EXIT_FAIL if any(i.severity in levels for i in issues) else EXIT_OK

        if args.command == "init":
            body = ["# Snapshot of what the current rules do. Edit it into the behaviour you want,",
                    "# then run `lintel test` whenever the settings change.", ""]
            if args.mode:
                body.append(f"mode {args.mode}")
            body += snapshot_lines(policy, args.mode)
            text = "\n".join(body) + "\n"
            if args.output:
                if os.path.exists(args.output) and not args.force:
                    return _fail(f"{args.output} exists; use --force to overwrite")
                with open(args.output, "w", encoding="utf-8") as fh:
                    fh.write(text)
                print(f"wrote {args.output}")
            else:
                sys.stdout.write(text)
            return EXIT_OK
    except (SettingsError, PolicyFileError, ValueError) as exc:
        return _fail(str(exc))
    except BrokenPipeError:
        return EXIT_OK
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
