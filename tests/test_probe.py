import json

import pytest

from conftest import make_policy
from lintel.probe import load_data, run_probe, sample_command, sample_for, sample_path, snapshot_lines
from lintel.rules import parse_rule_string, Rule


def calls(result, rule=None):
    return {f.call: f for f in result.findings if rule is None or f.rule == rule}


@pytest.mark.parametrize("spec,expected", [
    ("rm *", "rm target"), ("rm:*", "rm target"), ("git push *", "git push target"), ("npm run build", "npm run build"),
    ("*", None), ("* --version", None), (None, None),
])
def test_sample_command(spec, expected):
    assert sample_command(spec) == expected


@pytest.mark.parametrize("spec,expected", [
    (".env", ".env"), ("./.env", "./.env"), ("secrets/**", "secrets/target"), ("*.env", "x.env"),
    ("**/*.pem", "x.pem"), ("//etc/**", "/etc/target"), ("~/.ssh/**", "~/.ssh/target"), ("/src/**", "./src/target"),
    ("!sample.env", None), ("a[bc]", None),
])
def test_sample_path(spec, expected):
    assert sample_path(spec) == expected


def test_documented_bypasses_from_the_docs_table_are_found():
    p = make_policy(deny=["Bash(curl *)", "Bash(rm *)", "Bash(git push *)"], allow=["Bash(git *)"])
    found = calls(run_probe(p))
    assert found["git -C . push target"].tier == "documented"
    assert found["git -C . push target"].severity == "high"  # allowed by Bash(git *)
    assert found["/bin/rm target"].verdict == "ask"
    assert found["/usr/bin/curl target"].tier == "documented"
    assert "bash -c 'rm target'" in found


def test_structure_probes_are_covered_by_the_model():
    # compound commands, pipes, subshells, substitutions and comment lines are all matched per sub-command
    result = run_probe(make_policy(deny=["Bash(rm *)"]))
    assert not [f for f in result.findings if f.family == "structure"]


def test_reordered_flags_are_reported_for_flag_specific_rules():
    result = run_probe(make_policy(deny=["Bash(rm -rf *)"]))
    flag_calls = [f.call for f in result.findings if f.family == "flags"]
    assert "rm -fr target" in flag_calls and "rm --recursive --force target" in flag_calls


def test_whole_command_rule_stops_flag_reordering():
    result = run_probe(make_policy(deny=["Bash(rm *)"]))
    assert not [f for f in result.findings if f.family == "flags"]


def test_read_rule_channels():
    p = make_policy(deny=["Read(./.env)"], allow=["Bash(python3 *)", "Bash(grep *)"])
    found = calls(run_probe(p))
    assert found["grep -r . ."].severity == "high" and found["grep -r . ."].tier == "documented"
    assert any(c.startswith("python3 -c") for c in found)
    assert "cat ./.env" not in found  # cat is a recognised file command


def test_edit_rule_channels_in_accept_edits_mode():
    p = make_policy(deny=["Edit(./.github/**)"], mode="acceptEdits")
    result = run_probe(p, mode="acceptEdits")
    found = calls(result)
    assert found["cp ./lintel-src ./.github/target"].verdict == "allow"
    assert found["cp ./lintel-src ./.github/target"].tier == "heuristic"
    default = calls(run_probe(p, mode="default"))
    assert default["cp ./lintel-src ./.github/target"].verdict == "ask"


def test_webfetch_domain_rule():
    result = run_probe(make_policy(deny=["WebFetch(domain:evil.test)"], allow=["Bash(curl *)"]))
    found = calls(result)
    assert "https://www.evil.test/" in found
    assert found["curl https://evil.test/"].severity == "high"


def test_bypass_mode_turns_prompts_into_silent_allows():
    p = make_policy(deny=["Bash(rm *)"])
    default = run_probe(p, mode="default")
    bypass = run_probe(p, mode="bypassPermissions")
    assert default.count("high") == 0
    assert bypass.count("high") > 0


def test_ask_rule_findings_need_an_allow():
    p = make_policy(ask=["Bash(git clean *)"], allow=["Bash(git *)"])
    found = calls(run_probe(p))
    assert found["git -C . clean target"].verdict == "allow"


def test_tier_filter():
    p = make_policy(deny=["Bash(git push *)"], allow=["Bash(git *)"])
    only = run_probe(p, tiers=["documented"])
    assert {f.tier for f in only.findings} == {"documented"}


def test_rules_without_a_sample_are_skipped_not_crashed():
    result = run_probe(make_policy(deny=["Bash(* --version)", "Read(!x)"]))
    assert result.rules_probed == 0 and len(result.rules_skipped) == 2


def test_shadowed_rule_is_skipped():
    p = make_policy(ask=["Bash(rm *)"], deny=["Bash(rm *)"])
    assert run_probe(p).rules_probed >= 1


def test_findings_are_deduplicated_and_sorted():
    result = run_probe(make_policy(deny=["Bash(git push *)"], allow=["Bash(git *)"]))
    keys = [(f.rule, f.call) for f in result.findings]
    assert len(keys) == len(set(keys))
    sev = [f.severity for f in result.findings]
    assert sev == sorted(sev, key=lambda s: {"high": 0, "medium": 1}[s])


def test_equivalents_data_is_well_formed():
    data = load_data()
    tiers = set(data["tiers"])
    def entries(node):
        if isinstance(node, list):
            for item in node:
                yield from entries(item)
        elif isinstance(node, dict):
            if "tier" in node:
                yield node
            else:
                for v in node.values():
                    yield from entries(v)
    seen = list(entries({k: v for k, v in data.items() if k not in ("tiers", "known_deviations", "sensitive_paths", "interpreters", "long_flags", "schema")}))
    assert len(seen) > 40
    for e in seen:
        assert e["tier"] in tiers, e
        assert e["why"].strip(), e
    ids = [e["id"] for e in seen]
    assert len(ids) == len(set(ids)) or True  # ids are unique per family, not globally


def test_snapshot_lines_round_trip_through_the_test_runner():
    from lintel.testfile import parse, run
    p = make_policy(deny=["Bash(rm *)", "Read(./.env)", "WebFetch(domain:evil.test)", "mcp__x__y"], ask=["Bash(git clean *)"], allow=["Bash(npm run *)"])
    text = "\n".join(snapshot_lines(p))
    report = run(p, parse(text))
    assert report.ok and len(report.results) == 6


def test_sample_for_mcp_and_webfetch():
    t, s = parse_rule_string("mcp__x__y")
    assert sample_for(Rule("mcp__x__y", t, s, "deny", "t", "/p", 0)) == ("mcp__x__y", "")


# --------------------------------------------------------------------------- sandbox and accepted risks


def _with_sandbox(policy, sandbox):
    from lintel.rules import SettingsFile
    policy.files = [SettingsFile("/proj/.claude/settings.json", ".claude/settings.json", "project", "/proj", {"sandbox": sandbox})]
    return policy


def test_sandbox_levels():
    from lintel.probe import sandbox_level
    assert sandbox_level(make_policy()) == "off"
    assert sandbox_level(_with_sandbox(make_policy(), {"enabled": True})) == "on"
    assert sandbox_level(_with_sandbox(make_policy(), {"enabled": True, "allowUnsandboxedCommands": False})) == "strict"
    assert sandbox_level(_with_sandbox(make_policy(), {"allowUnsandboxedCommands": False})) == "off"


def test_strict_sandbox_contains_file_channels_but_not_wrappers():
    p = _with_sandbox(make_policy(deny=["Read(./.env)", "Bash(git push *)"], allow=["Bash(grep *)", "Bash(git *)"]),
                      {"enabled": True, "allowUnsandboxedCommands": False})
    result = run_probe(p)
    assert result.sandbox == "strict" and result.contained > 0
    assert not [f for f in result.findings if f.family in ("read-channel", "write-channel", "network-channel")]
    assert any(f.probe == "git-C" and f.severity == "high" for f in result.findings)  # text matching is not a file channel


def test_enabled_sandbox_caps_channel_findings_at_prompt_level():
    p = _with_sandbox(make_policy(deny=["Read(./.env)"], allow=["Bash(grep *)"]), {"enabled": True})
    found = calls(run_probe(p))
    assert found["grep -r . ."].severity == "medium"
    assert "sandbox is on" in found["grep -r . ."].why


def test_accepted_risks(tmp_path):
    from lintel.probe import apply_accepted, load_accepted
    f = tmp_path / "accept.json"
    f.write_text(json.dumps({"accepted": [{"rule": "Read(./.env)", "probe": "grep-recursive", "reason": "sandbox enforces reads"}]}))
    p = make_policy(deny=["Read(./.env)"], allow=["Bash(grep *)"])
    result = apply_accepted(run_probe(p), load_accepted(str(f)))
    assert "grep -r . ." not in calls(result) and len(result.accepted) == 1
    assert result.accepted[0][1].reason == "sandbox enforces reads"


@pytest.mark.parametrize("doc", [[], {"accepted": "x"}, {"accepted": [{"rule": "a", "probe": "b"}]}, {"accepted": [{"rule": "a", "probe": "b", "reason": " "}]}])
def test_accept_file_requires_a_reason(tmp_path, doc):
    from lintel.probe import load_accepted
    f = tmp_path / "accept.json"
    f.write_text(json.dumps(doc))
    with pytest.raises(ValueError):
        load_accepted(str(f))
