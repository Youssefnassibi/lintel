import pytest

from conftest import make_policy
from lintel.audit import audit
from lintel.rules import SettingsFile


def ids(policy):
    return [i.id for i in audit(policy)]


BASE = ["Read(./.env)", "Read(./.env.*)", "Read(~/.ssh/**)", "Read(~/.aws/**)", "Read(**/*.pem)", "Read(./secrets/**)"]


def test_clean_policy_has_no_findings():
    p = make_policy(deny=BASE + ["Bash(rm *)"], allow=["Bash(npm run test *)"])
    assert audit(p) == []


@pytest.mark.parametrize("allow,expected", [
    (["Bash"], "LNT002"), (["Bash(*)"], "LNT002"), (["Bash(python3 *)"], "LNT006"), (["Bash(sudo *)"], "LNT006"),
    (["mcp__*"], "LNT012"), (["WebFetch(domain:*)"], "LNT013"),
])
def test_dangerous_allow_rules(allow, expected):
    assert expected in ids(make_policy(deny=BASE, allow=allow))


@pytest.mark.parametrize("deny,expected", [
    (["Write(src/**)"], "LNT004"), (["Grep(src/**)"], "LNT004"), (["Read(/etc/**)"], "LNT005"),
    (["Bash(git:* push)"], "LNT003"), (["Bash(rm -rf *)"], "LNT007"), (["Bash(curl http://x.test/ *)"], "LNT007"),
])
def test_rule_mistakes(deny, expected):
    assert expected in ids(make_policy(deny=BASE + deny))


def test_fixed_rule_is_not_flagged():
    assert "LNT005" not in ids(make_policy(deny=BASE + ["Read(//etc/**)"]))
    assert "LNT004" not in ids(make_policy(deny=BASE + ["Edit(src/**)"]))
    assert "LNT007" not in ids(make_policy(deny=BASE + ["Bash(git push *)"]))  # a subcommand is not an argument constraint


def test_overridden_allow():
    assert "LNT008" in ids(make_policy(deny=BASE + ["Bash(rm *)"], allow=["Bash(rm *)"]))


def test_duplicates_and_missing_deny():
    assert "LNT015" in ids(make_policy(deny=BASE, allow=["Bash(ls *)", "Bash(ls *)"]))
    assert "LNT014" in ids(make_policy(allow=["Bash(ls *)"]))


def test_missing_secret_denies_are_listed():
    issue = next(i for i in audit(make_policy(deny=["Bash(rm *)"])) if i.id == "LNT010")
    assert ".env" in issue.detail and "~/.ssh/**" in issue.detail


def test_settings_level_switches():
    sf = SettingsFile("/proj/.claude/settings.json", ".claude/settings.json", "project", "/proj",
                      {"permissions": {"defaultMode": "bypassPermissions", "additionalDirectories": ["/", "../app"]}})
    p = make_policy(deny=BASE)
    p.files = [sf]
    found = ids(p)
    assert "LNT009" in found and found.count("LNT011") == 1


def test_invalid_entries_are_reported():
    from lintel.rules import Problem
    p = make_policy(deny=BASE)
    p.problems = [Problem("Bash()", "deny", ".claude/settings.json", "empty specifier")]
    assert "LNT001" in ids(p)


def test_sorted_by_severity():
    order = {"error": 0, "warning": 1, "info": 2}
    sev = [order[i.severity] for i in audit(make_policy(allow=["Bash", "Bash(ls *)", "Bash(ls *)"]))]
    assert sev == sorted(sev)
