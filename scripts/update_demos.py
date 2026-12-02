#!/usr/bin/env python3
"""Keep the command output shown in the docs identical to what Lintel really prints.

Blocks in Markdown files look like::

    <!-- demo:probe-weak -->
    ...generated...
    <!-- /demo -->

Run ``python scripts/update_demos.py`` to rewrite them, or ``--check`` (used by the tests and
CI) to fail when a block is stale.
"""

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ["README.md", "docs/USAGE.md"]

# name -> (directory relative to the repo root, lintel arguments)
DEMOS = {
    "check-denied": ("examples/project-good", ["check", "Bash", "rm -rf build/"]),
    "check-gap": ("examples/project-weak", ["check", "--explain", "Bash", "git -C . push origin main"]),
    "test-weak": ("examples/project-weak", ["test", "policy.lintel"]),
    "probe-weak": ("examples/project-weak", ["probe", "--tier", "documented", "--per-rule", "0"]),
    "probe-good": ("examples/project-good", ["probe", "--per-rule", "0"]),
    "audit-weak": ("examples/project-weak", ["audit"]),
    "audit-good": ("examples/project-good", ["audit"]),
    "init-good": ("examples/project-good", ["init"]),
}


def render(name):
    cwd, args = DEMOS[name]
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"), PYTHONIOENCODING="utf-8")
    env.pop("NO_COLOR", None)
    proc = subprocess.run([sys.executable, "-m", "lintel"] + args + ["--no-color"], cwd=os.path.join(ROOT, cwd),
                          capture_output=True, text=True, env=env)
    shown = " ".join(a if re.fullmatch(r"[\w./=-]+", a) else repr(a) if "'" not in a else '"' + a + '"' for a in args)
    body = proc.stdout.rstrip("\n")
    return "```text\n$ lintel " + shown + "\n" + body + "\n```"


PATTERN = re.compile(r"(<!-- demo:(?P<name>[\w-]+) -->\n)(?P<body>.*?)(\n<!-- /demo -->)", re.S)


def process(path, write):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    stale = []

    def sub(m):
        name = m.group("name")
        new = render(name)
        if m.group("body") != new:
            stale.append(name)
        return m.group(1) + new + m.group(4)

    out = PATTERN.sub(sub, text)
    if write and out != text:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(out)
    return stale


def main(argv):
    check = "--check" in argv
    stale = []
    for rel in FILES:
        path = os.path.join(ROOT, rel)
        if os.path.exists(path):
            stale += [f"{rel}:{n}" for n in process(path, write=not check)]
    if check and stale:
        print("stale demo blocks (run python scripts/update_demos.py): " + ", ".join(stale), file=sys.stderr)
        return 1
    print("demo blocks are up to date" if check else f"updated {len(stale)} block(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
