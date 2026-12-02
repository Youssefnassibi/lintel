"""Which Bash commands Claude Code runs without a prompt ("read-only commands").

The documentation names ``ls, cat, echo, pwd, head, tail, grep, find, wc, which, diff,
stat, du, cd`` and "read-only forms of git", and notes that the set is not configurable
and larger than the examples (``sort``, ``sed``, ``file``, ``ps``, ``docker`` also appear).
Lintel models the documented members only; anything else is treated as needing a prompt.
That is the *safe* direction for allow-side findings and is called out in docs/MODEL.md.
"""

from __future__ import annotations

import re
from typing import List

from .shellparse import Sub, strip_wrappers

READ_ONLY_PROGS = frozenset(
    {"ls", "cat", "echo", "pwd", "head", "tail", "grep", "find", "wc", "which", "diff", "stat", "du",
     "cd", "sort", "sed", "file"}
)
FIND_ACTIONS = frozenset(
    {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-rm", "-fprint", "-fprint0", "-fprintf", "-fls",
     "-files0-from"}
)
GIT_READ_SUBCOMMANDS = frozenset(
    {"status", "diff", "log", "show", "blame", "ls-files", "ls-tree", "rev-parse", "describe", "shortlog",
     "rev-list", "cat-file", "show-ref", "for-each-ref", "grep"}
)
GIT_BAD_FLAGS = ("--output", "--ext-diff", "--textconv", "--open-files-in-pager", "-O")
GLOB_CHARS = re.compile(r"[*?\[]")


def program_and_args(sub: Sub) -> "tuple[str, List[str], List[str]]":
    """(program, argument values, argument raw texts) after wrapper stripping."""
    k = strip_wrappers(sub.tokens, for_allow=True)
    if k >= len(sub.tokens):
        return "", [], []
    rest = sub.tokens[k + 1 :]
    return sub.tokens[k].value, [t.value for t in rest], [t.raw for t in rest]


def is_read_only(sub: Sub) -> bool:
    prog, args, raws = program_and_args(sub)
    if prog == "git":
        return _git_read_only(args, raws)
    if prog not in READ_ONLY_PROGS:
        return False
    if prog == "find" and any(a in FIND_ACTIONS for a in args):
        return False
    if prog == "sed" and _sed_writes(args):
        return False
    if prog in ("find", "sort", "sed") and any(GLOB_CHARS.search(r) and not _quoted(r) for r in raws):
        return False  # an unquoted glob could expand to a write-capable flag
    return True


def _quoted(raw: str) -> bool:
    return len(raw) >= 2 and raw[0] in "'\"" and raw[-1] == raw[0]


def _sed_writes(args: List[str]) -> bool:
    for a in args:
        if a == "--in-place" or a.startswith("--in-place="):
            return True
        if re.match(r"^-[a-zA-Z]*i", a) and not a.startswith("--"):
            return True
        if re.search(r"(^|[;{}\s])[wWe]\s", a) and not a.startswith("-"):
            return True  # `w file` / `e cmd` inside the script
    return False


def _git_read_only(args: List[str], raws: List[str]) -> bool:
    if not args or args[0].startswith("-"):
        return False  # global options such as -c / -C can run programs
    sub, rest = args[0], args[1:]
    if any(a.startswith(GIT_BAD_FLAGS) for a in rest):
        return False
    if any(GLOB_CHARS.search(r) and not _quoted(r) for r in raws):
        return False
    if sub in GIT_READ_SUBCOMMANDS:
        return True
    if sub == "branch":
        return all(a in ("-a", "-r", "-v", "-vv", "--list", "-l", "--show-current", "--all", "--remotes") for a in rest)
    if sub == "tag":
        return not rest or rest in (["-l"], ["--list"])
    if sub == "remote":
        return not rest or rest == ["-v"]
    return False
