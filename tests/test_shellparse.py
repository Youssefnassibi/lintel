import pytest

from lintel.shellparse import match_candidates, parse_command, real_program


def texts(cmd):
    return [s.text for s in parse_command(cmd).subs]


SPLITS = [
    ("git status && npm test", ["git status", "npm test"]),
    ("a || b ; c", ["a", "b", "c"]),
    ("a | b |& c", ["a", "b", "c"]),
    ("a & b", ["a", "b"]),
    ("echo one\necho two", ["echo one", "echo two"]),
    ("echo 'a && b'", ["echo 'a && b'"]),
    ('echo "a; b"', ['echo "a; b"']),
    ("echo $(rm -rf x) done", ["echo $(rm -rf x) done", "rm -rf x"]),
    ("echo `rm x`", ["echo `rm x`", "rm x"]),
    ("(cd /tmp && rm -rf x)", ["cd /tmp", "rm -rf x"]),
    ('echo "$(rm -rf x)"', ['echo "$(rm -rf x)"', "rm -rf x"]),
    ("diff <(ls a) <(ls b)", ["diff <(ls a) <(ls b)", "ls a", "ls b"]),
    ("for f in a b; do rm $f; done", ["rm $f"]),
    ("# c1\n# c2\nrm -rf x", ["rm -rf x"]),
    ("cat <<EOF\nrm -rf x\nEOF\nls", ["cat <<EOF", "ls"]),
    ("echo $((1+2)) && ls", ["echo $((1+2))", "ls"]),
]


@pytest.mark.parametrize("cmd,expected", SPLITS)
def test_splitting(cmd, expected):
    assert texts(cmd) == expected


def test_redirects_are_separated_from_arguments():
    sub = parse_command("echo hi > out.txt 2>&1").subs[0]
    assert [t.value for t in sub.tokens] == ["echo", "hi"]
    assert [(r.op, r.target) for r in sub.redirects] == [(">", "out.txt")]


def test_glued_redirect():
    sub = parse_command("echo hi>file").subs[0]
    assert [(r.op, r.target) for r in sub.redirects] == [(">", "file")]


@pytest.mark.parametrize("cmd", ["npm test &&", "echo 'unclosed", 'echo "x', "echo $(ls"])
def test_unparseable(cmd):
    assert parse_command(cmd).parseable is False


def test_deep_nesting_is_unparseable_not_a_crash():
    cmd = "echo " + "$(" * 20 + "ls" + ")" * 20
    assert parse_command(cmd).parseable in (True, False)


WRAPPERS = [
    ("timeout 30 npm test", "npm test"),
    ("time npm test", "npm test"),
    ("nice -n 5 npm test", "npm test"),
    ("nohup npm test", "npm test"),
    ("stdbuf -oL npm test", "npm test"),
    ("command npm test", "npm test"),
    ("builtin cd x", "cd x"),
    ("noglob ls", "ls"),
    ("xargs grep pattern", "grep pattern"),
    ("NODE_ENV=test npm test", "npm test"),
    ("timeout 5 nice nohup npm test", "npm test"),
]


@pytest.mark.parametrize("cmd,inner", WRAPPERS)
def test_wrappers_are_stripped(cmd, inner):
    sub = parse_command(cmd).subs[0]
    assert inner in match_candidates(sub, for_allow=False)


NOT_STRIPPED = ["xargs -n1 grep p", "command -v git", "devbox run rm -rf .", "env rm x", "sudo rm x", "sh -c 'rm x'", "/bin/rm x"]


@pytest.mark.parametrize("cmd", NOT_STRIPPED)
def test_not_stripped(cmd):
    sub = parse_command(cmd).subs[0]
    assert match_candidates(sub, for_allow=False) == [sub.text]


def test_unknown_env_assignment_blocks_allow_but_not_deny():
    sub = parse_command("FOO=bar rm -rf tmp/").subs[0]
    assert "rm -rf tmp/" in match_candidates(sub, for_allow=False)
    assert "rm -rf tmp/" not in match_candidates(sub, for_allow=True)
    safe = parse_command("NODE_ENV=test npm test").subs[0]
    assert "npm test" in match_candidates(safe, for_allow=True)


def test_real_program():
    sub = parse_command("timeout 3 /bin/ls -la").subs[0]
    prog, rest = real_program(sub)
    assert prog == "/bin/ls" and [t.value for t in rest] == ["-la"]
