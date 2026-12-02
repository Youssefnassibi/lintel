"""Matcher behaviour taken from the tables in the Claude Code permissions documentation."""

import pytest

from lintel.matchers import PathPattern, bash_spec_matches, domain_matches, hostname_of, tool_name_matches

BASH = [
    # (rule specifier, command, expected) - docs: "Wildcard patterns"
    ("npm run build", "npm run build", True),
    ("npm run build", "npm run build --watch", False),
    ("git * main", "git merge main", True),
    ("git * main", "git push origin main", True),
    ("git * main", "git -c core.fsmonitor=x diff main", True),
    ("git * main", "git log", False),
    ("* --version", "node --version", True),
    ("* --version", "bash -c 'echo hi' --version", True),
    ("* --version", "node -v", False),
    ("ls *", "ls -la", True),
    ("ls *", "ls", True),
    ("ls *", "lsof", False),
    ("ls*", "ls -la", True),
    ("ls*", "lsof", True),
    ("* --help *", "npm --help x", True),
    ("* --help *", "npm --help", False),
    ("git log *", "git log", True),
    ("ls:*", "ls", True),
    ("ls:*", "ls -la", True),
    ("git:* push", "git push", False),
]


@pytest.mark.parametrize("spec,cmd,expected", BASH)
def test_bash_wildcards(spec, cmd, expected):
    assert bash_spec_matches(spec, cmd) is expected


def test_bare_and_star_match_everything():
    assert bash_spec_matches(None, "anything at all")
    assert bash_spec_matches("*", "anything at all")


def P(spec, kind="deny", cwd="/proj", home="/home/alice", anchor="/proj"):
    return PathPattern(spec, kind, cwd, home, anchor)


PATHS = [
    # docs: "How deep a pattern matches" (top-level src/ and a nested vendor copy)
    ("Edit(src/**)", "allow", "/proj/src/app.ts", True),
    ("Edit(src/**)", "allow", "/proj/vendor/pkg/src/lib.js", False),
    ("Edit(src/**)", "deny", "/proj/src/app.ts", True),
    ("Edit(src/**)", "deny", "/proj/vendor/pkg/src/lib.js", True),
    ("Edit(src/**)", "ask", "/proj/vendor/pkg/src/lib.js", True),
    ("Edit(/src/**)", "deny", "/proj/src/app.ts", True),
    ("Edit(/src/**)", "deny", "/proj/vendor/pkg/src/lib.js", False),
    ("Edit(/src/**)", "allow", "/proj/vendor/pkg/src/lib.js", False),
    ("Edit(**/src/**)", "allow", "/proj/src/app.ts", True),
    ("Edit(**/src/**)", "allow", "/proj/vendor/pkg/src/lib.js", True),
    # bare filenames follow gitignore: any depth, never outside the anchor
    ("Read(.env)", "deny", "/proj/.env", True),
    ("Read(.env)", "deny", "/proj/a/b/.env", True),
    ("Read(**/.env)", "deny", "/proj/a/b/.env", True),
    ("Read(.env)", "deny", "/other/.env", False),
    ("Read(.env)", "deny", "/.env", False),
    ("Read(//**/.env)", "deny", "/other/.env", True),
    ("Read(./.env)", "deny", "/proj/.env", True),
    ("Read(./.env)", "deny", "/proj/sub/.env", False),
    # anchors
    ("Read(//etc/**)", "deny", "/etc/hosts", True),
    ("Read(~/.ssh/**)", "deny", "/home/alice/.ssh/id_rsa", True),
    ("Read(~/Documents/*.pdf)", "deny", "/home/alice/Documents/a.pdf", True),
    ("Read(~/Documents/*.pdf)", "deny", "/home/alice/Documents/sub/a.pdf", False),
    ("Read(/Users/alice/file)", "deny", "/Users/alice/file", False),  # single slash is NOT absolute
    ("Read(/Users/alice/file)", "deny", "/proj/Users/alice/file", True),
    ("Read(*.env)", "deny", "/proj/x/prod.env", True),
    ("Read(secrets/**)", "deny", "/proj/a/secrets/key", True),
    ("Read(secrets)", "deny", "/proj/secrets/key", True),  # a denied directory covers what is inside
]


@pytest.mark.parametrize("rule,kind,path,expected", PATHS)
def test_path_patterns(rule, kind, path, expected):
    spec = rule[rule.index("(") + 1 : -1]
    assert P(spec, kind).matches(path) is expected


def test_user_settings_anchor_is_claude_dir():
    # docs: Read(/secrets/**) in user settings blocks ~/.claude/secrets/**, not ./secrets
    p = PathPattern("/secrets/**", "deny", "/proj", "/home/alice", "/home/alice/.claude")
    assert p.matches("/home/alice/.claude/secrets/x")
    assert not p.matches("/proj/secrets/x")


DOMAINS = [
    ("example.com", "example.com", True),
    ("example.com", "api.example.com", False),
    ("*.example.com", "api.example.com", True),
    ("*.example.com", "a.b.example.com", True),
    ("*.example.com", "example.com", False),
    ("*", "anything.test", True),
    ("EXAMPLE.com", "example.COM", True),
    ("example.com", "example.com.evil.test", False),
]


@pytest.mark.parametrize("rule,host,expected", DOMAINS)
def test_domains(rule, host, expected):
    assert domain_matches(rule, host) is expected


def test_hostname_extraction():
    assert hostname_of("https://Example.com@evil.test:8443/x") == "evil.test"
    assert hostname_of("https://example.com./a") == "example.com"
    assert hostname_of("example.com/path") == "example.com"


TOOLS = [
    ("mcp__github", "mcp__github__create_issue", "deny", True),
    ("mcp__github", "mcp__githubx__create_issue", "deny", False),
    ("mcp__github__get_*", "mcp__github__get_issue", "allow", True),
    ("mcp__github__get_*", "mcp__github__delete_repo", "allow", False),
    ("mcp__*", "mcp__a__b", "deny", True),
    ("mcp__*", "mcp__a__b", "allow", False),  # unanchored allow glob is skipped
    ("*", "Bash", "deny", True),
    ("*", "Bash", "allow", False),
    ("B*", "Bash", "allow", False),
]


@pytest.mark.parametrize("rule,tool,kind,expected", TOOLS)
def test_tool_names(rule, tool, kind, expected):
    assert tool_name_matches(rule, tool, kind) is expected
