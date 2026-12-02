"""Small, dependency-free shell command analysis.

This is *not* a full shell parser. It models only what the Claude Code permission
documentation says about Bash rules: compound commands are split on
``&&  ||  ;  |  |&  &`` and newlines, commands nested in ``$(...)``, backticks,
process substitutions and subshells are analysed too, and a fixed set of
wrappers (``timeout``, ``time``, ``nice``, ``nohup``, ``stdbuf``, ``command``,
``builtin``, ``noglob`` and bare ``xargs``) is stripped before rule matching.

Lintel never executes anything it parses.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

MAX_DEPTH = 8


@dataclass
class Token:
    raw: str  # exact source text
    value: str  # text after quote removal
    start: int
    end: int


@dataclass
class Redirect:
    op: str
    target: str


@dataclass
class Sub:
    """One simple command extracted from a (possibly compound) command line."""

    text: str  # source text, starting at the first word
    tokens: List[Token]  # argv-like tokens, redirections removed
    redirects: List[Redirect] = field(default_factory=list)
    nested: bool = False  # found inside $(), backticks, ( ) ...

    def normalized(self) -> str:
        return " ".join(t.raw for t in self.tokens)


@dataclass
class Parsed:
    original: str
    subs: List[Sub] = field(default_factory=list)
    parseable: bool = True
    notes: List[str] = field(default_factory=list)


# --------------------------------------------------------------------------- scanning


def _find_matching_paren(s: str, open_idx: int) -> int:
    """Index of the ')' matching the '(' at ``open_idx`` or -1."""
    depth = 0
    i = open_idx
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                return -1
            i = j + 1
            continue
        if c == '"':
            j = i + 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            if j >= n:
                return -1
            i = j + 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _find_backtick(s: str, start: int) -> int:
    i = start
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == "`":
            return i
        i += 1
    return -1


_HEREDOC = re.compile(r"<<(-?)[ \t]*(?:'([^']*)'|\"([^\"]*)\"|([^\s;&|<>()]+))")


def _split(s: str) -> Tuple[List[str], List[str], bool, bool]:
    """Split ``s`` at top-level separators.

    Returns (segments, inner_command_strings, ok, trailing_and_or).
    """
    segs: List[str] = []
    inner: List[str] = []
    ok = True
    n = len(s)
    i = 0
    start = 0
    pending_heredocs: List[Tuple[str, bool]] = []
    last_sep = ""

    def at_segment_start(pos: int) -> bool:
        return s[start:pos].strip() == ""

    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                ok = False
                i = n
                break
            i = j + 1
            continue
        if c == '"':
            j = i + 1
            while j < n and s[j] != '"':
                if s[j] == "\\":
                    j += 2
                    continue
                if s.startswith("$((", j):
                    k = _find_matching_paren(s, j + 1)
                    j = (k + 1) if k >= 0 else n
                    continue
                if s.startswith("$(", j):
                    k = _find_matching_paren(s, j + 1)
                    if k < 0:
                        ok = False
                        j = n
                        break
                    inner.append(s[j + 2 : k])
                    j = k + 1
                    continue
                if s[j] == "`":
                    k = _find_backtick(s, j + 1)
                    if k < 0:
                        ok = False
                        j = n
                        break
                    inner.append(s[j + 1 : k])
                    j = k + 1
                    continue
                j += 1
            if j >= n:
                ok = False
                i = n
                break
            i = j + 1
            continue
        if s.startswith("$((", i):
            k = _find_matching_paren(s, i + 1)
            i = (k + 1) if k >= 0 else n
            continue
        if s.startswith("$(", i) or s.startswith("<(", i) or s.startswith(">(", i):
            k = _find_matching_paren(s, i + 1)
            if k < 0:
                ok = False
                i = n
                break
            inner.append(s[i + 2 : k])
            i = k + 1
            continue
        if c == "`":
            k = _find_backtick(s, i + 1)
            if k < 0:
                ok = False
                i = n
                break
            inner.append(s[i + 1 : k])
            i = k + 1
            continue
        if c == "(" and at_segment_start(i):
            k = _find_matching_paren(s, i)
            if k < 0:
                ok = False
                i = n
                break
            inner.append(s[i + 1 : k])
            i = k + 1
            start = i
            continue
        if c == "#" and (i == 0 or s[i - 1] in " \t\n;|&("):
            j = s.find("\n", i)
            i = n if j < 0 else j
            continue
        if s.startswith("<<", i) and not s.startswith("<<<", i):
            m = _HEREDOC.match(s, i)
            if m:
                delim = m.group(2) or m.group(3) or m.group(4) or ""
                pending_heredocs.append((delim, m.group(1) == "-"))
                i = i + 2  # keep tokenising normally; the delimiter is an ordinary word
                continue
        sep = ""
        if s.startswith("&&", i) or s.startswith("||", i) or s.startswith("|&", i):
            sep = s[i : i + 2]
        elif c == ";":
            sep = ";"
            if s.startswith(";;", i):
                sep = ";;"
        elif c == "|":
            sep = "|"
        elif c == "&":
            prev = s[i - 1] if i > 0 else ""
            nxt = s[i + 1] if i + 1 < n else ""
            if prev in "<>" or nxt == ">":
                i += 1
                continue
            sep = "&"
        elif c == "\n":
            sep = "\n"
        if sep:
            segs.append(s[start:i])
            last_sep = sep
            i += len(sep)
            if sep == "\n" and pending_heredocs:
                for delim, strip_tabs in pending_heredocs:
                    while i < n:
                        eol = s.find("\n", i)
                        line = s[i:] if eol < 0 else s[i:eol]
                        i = n if eol < 0 else eol + 1
                        if (line.lstrip("\t") if strip_tabs else line) == delim:
                            break
                pending_heredocs = []
            start = i
            continue
        i += 1
    tail = s[start:]
    segs.append(tail)
    trailing = last_sep in ("&&", "||") and tail.strip() == ""
    return segs, inner, ok, trailing


# --------------------------------------------------------------------------- tokens

_REDIR_OP = re.compile(r"^\d*(?:>>|>\||>|&>>|&>|<<<|<<-|<<|<>|<)$")
_REDIR_DUP = re.compile(r"^\d*[<>]&[\d-]*$")
_OPS = ("&>>", "<<<", ">>", ">|", ">&", "&>", "<<-", "<<", "<&", "<>", ">", "<")


def tokenize(seg: str) -> List[Token]:
    toks: List[Token] = []
    i = 0
    n = len(seg)
    while i < n:
        if seg[i].isspace():
            i += 1
            continue
        if seg[i] == "#":
            break  # comment: ignore the rest of the segment
        start = i
        val: List[str] = []
        redirect_done = False
        while i < n and not seg[i].isspace():
            c = seg[i]
            if c == "\\":
                if i + 1 < n:
                    val.append(seg[i + 1])
                    i += 2
                else:
                    i += 1
                continue
            if c == "'":
                j = seg.find("'", i + 1)
                if j < 0:
                    j = n
                val.append(seg[i + 1 : j])
                i = j + 1
                continue
            if c == '"':
                j = i + 1
                buf: List[str] = []
                while j < n and seg[j] != '"':
                    if seg[j] == "\\" and j + 1 < n and seg[j + 1] in '"\\$`':
                        buf.append(seg[j + 1])
                        j += 2
                    else:
                        buf.append(seg[j])
                        j += 1
                val.append("".join(buf))
                i = j + 1
                continue
            if seg.startswith("$(", i) or seg.startswith("<(", i) or seg.startswith(">(", i):
                k = _find_matching_paren(seg, i + 1)
                k = n - 1 if k < 0 else k
                val.append(seg[i : k + 1])
                i = k + 1
                continue
            if c == "`":
                k = _find_backtick(seg, i + 1)
                k = n - 1 if k < 0 else k
                val.append(seg[i : k + 1])
                i = k + 1
                continue
            if c in "<>":
                cur = "".join(val)
                if cur and not (cur.isdigit() or cur == "&"):
                    break  # glued redirect: close the current word, the operator starts a new token
                op = next((o for o in _OPS if seg.startswith(o, i)), c)
                i += len(op)
                if op.endswith("&"):
                    while i < n and (seg[i].isdigit() or seg[i] == "-"):
                        i += 1
                toks.append(Token(raw=seg[start:i], value=seg[start:i], start=start, end=i))
                redirect_done = True
                break
            val.append(c)
            i += 1
        if redirect_done:
            continue
        raw = seg[start:i]
        if raw:
            toks.append(Token(raw=raw, value="".join(val), start=start, end=i))
    return toks


_RESERVED_PREFIX = {"if", "then", "else", "elif", "do", "while", "until", "!", "{"}
_RESERVED_SKIP = {"fi", "done", "esac", "}", "for", "case", "select", "in", ";;"}


def _make_sub(seg: str, nested: bool) -> Optional[Sub]:
    toks = tokenize(seg)
    while toks and toks[0].raw in _RESERVED_PREFIX:
        toks = toks[1:]
    if toks and toks[0].raw.endswith("()"):
        toks = toks[1:]
        if toks and toks[0].raw == "{":
            toks = toks[1:]
    if not toks:
        return None
    if toks[0].raw in _RESERVED_SKIP:
        return None
    argv: List[Token] = []
    redirects: List[Redirect] = []
    i = 0
    while i < len(toks):
        t = toks[i]
        if _REDIR_DUP.match(t.raw):
            i += 1
            continue
        if _REDIR_OP.match(t.raw):
            op = re.sub(r"^\d+", "", t.raw)
            if i + 1 < len(toks):
                redirects.append(Redirect(op=op, target=toks[i + 1].value))
                i += 2
            else:
                i += 1
            continue
        argv.append(t)
        i += 1
    if not argv:
        return None
    text = seg[argv[0].start : toks[-1].end].strip()
    return Sub(text=text, tokens=argv, redirects=redirects, nested=nested)


def parse_command(cmd: str, _depth: int = 0, _nested: bool = False) -> Parsed:
    parsed = Parsed(original=cmd)
    if _depth > MAX_DEPTH:
        parsed.parseable = False
        parsed.notes.append("nesting too deep; treated as unparseable")
        return parsed
    segs, inner, ok, trailing = _split(cmd)
    if not ok:
        parsed.parseable = False
        parsed.notes.append("unbalanced quote or substitution")
    if trailing:
        parsed.parseable = False
        parsed.notes.append("dangling && / || operator")
    for seg in segs:
        sub = _make_sub(seg, _nested)
        if sub is not None:
            parsed.subs.append(sub)
    for text in inner:
        child = parse_command(text, _depth + 1, True)
        parsed.subs.extend(child.subs)
        if not child.parseable:
            parsed.parseable = False
            parsed.notes.extend(child.notes)
    return parsed


# --------------------------------------------------------------------------- wrappers

ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

# Variables Claude Code treats as safe to ignore for *allow* matching. The docs say
# "certain known-safe environment variables" without listing them; this is an
# approximation (see docs/MODEL.md). Deny/ask matching ignores every assignment.
SAFE_ENV = frozenset(
    {
        "NODE_ENV", "RUST_BACKTRACE", "RUST_LOG", "PYTHONUNBUFFERED", "CI", "FORCE_COLOR",
        "NO_COLOR", "TZ", "LANG", "LC_ALL", "GOOS", "GOARCH", "CGO_ENABLED", "DEBUG",
    }
)


def _skip_timeout(tokens: List[Token], i: int) -> int:
    n = len(tokens)
    while i < n and tokens[i].raw.startswith("-"):
        raw = tokens[i].raw
        i += 1
        if raw in ("-s", "-k", "--signal", "--kill-after") and i < n:
            i += 1
    if i < n:  # the DURATION positional
        i += 1
    return i


def strip_wrappers(tokens: List[Token], for_allow: bool = False) -> int:
    """Index of the first token that is the real command after wrapper stripping."""
    i = 0
    n = len(tokens)
    while i < n:
        t = tokens[i].raw
        if ENV_ASSIGN.match(t):
            if for_allow and t.split("=", 1)[0] not in SAFE_ENV:
                break
            i += 1
            continue
        if t == "timeout":
            i = _skip_timeout(tokens, i + 1)
            continue
        if t == "time":
            i += 1
            if i < n and tokens[i].raw == "-p":
                i += 1
            continue
        if t == "nice":
            i += 1
            while i < n and tokens[i].raw.startswith("-"):
                raw = tokens[i].raw
                i += 1
                if raw == "-n" and i < n:
                    i += 1
            continue
        if t in ("nohup", "builtin", "noglob"):
            i += 1
            continue
        if t == "stdbuf":
            i += 1
            while i < n and tokens[i].raw.startswith("-"):
                raw = tokens[i].raw
                i += 1
                if raw in ("-i", "-o", "-e") and i < n:
                    i += 1
            continue
        if t == "command":
            if i + 1 < n and tokens[i + 1].raw in ("-v", "-V"):
                break
            i += 1
            if i < n and tokens[i].raw == "-p":
                i += 1
            continue
        if t == "xargs":
            if i + 1 < n and not tokens[i + 1].raw.startswith("-"):
                i += 1
                continue
            break
        break
    return i


def match_candidates(sub: Sub, for_allow: bool = False) -> List[str]:
    """Texts a Bash rule is matched against for one sub-command."""
    out: List[str] = [sub.text]
    norm = sub.normalized()
    if norm != sub.text:
        out.append(norm)
    k = strip_wrappers(sub.tokens, for_allow)
    if 0 < k < len(sub.tokens):
        base = sub.tokens[0].start
        stripped = sub.text[sub.tokens[k].start - base :]
        out.append(stripped)
        out.append(" ".join(t.raw for t in sub.tokens[k:]))
    seen = set()
    uniq: List[str] = []
    for c in out:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return uniq


def real_program(sub: Sub, for_allow: bool = True) -> Tuple[str, List[Token]]:
    """Return (program name, remaining argument tokens) after wrapper stripping."""
    k = strip_wrappers(sub.tokens, for_allow)
    if k >= len(sub.tokens):
        return "", []
    return sub.tokens[k].value, sub.tokens[k + 1 :]
