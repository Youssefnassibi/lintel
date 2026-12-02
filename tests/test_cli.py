import json
import os
import subprocess
import sys

import pytest

from lintel.cli import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOOD = os.path.join(ROOT, "examples", "project-good")
WEAK = os.path.join(ROOT, "examples", "project-weak")


def run_cli(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def project(tmp_path, settings, name="settings.json"):
    d = tmp_path / ".claude"
    d.mkdir()
    (d / name).write_text(json.dumps(settings))
    return str(tmp_path)


def test_module_entry_point_prints_version():
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    out = subprocess.run([sys.executable, "-m", "lintel", "--version"], capture_output=True, text=True, env=env)
    assert out.returncode == 0 and out.stdout.startswith("lintel ")


def test_check_denied_call_exits_1(capsys):
    code, out, _ = run_cli(capsys, "check", "--cwd", GOOD, "--no-color", "Bash", "rm -rf build/")
    assert code == 1 and out.startswith("DENY") and "Bash(rm *)" in out


def test_check_allowed_call_exits_0_and_explains(capsys):
    code, out, _ = run_cli(capsys, "check", "--cwd", GOOD, "--no-color", "--explain", "Bash", "git status")
    assert code == 0 and out.startswith("ALLOW") and "trace:" in out


def test_check_json(capsys):
    code, out, _ = run_cli(capsys, "check", "--cwd", GOOD, "--format", "json", "Read", ".env")
    doc = json.loads(out)
    assert doc["verdict"] == "deny" and doc["rule"] == "Read(./.env)"


def test_check_multiline_escape(capsys):
    code, out, _ = run_cli(capsys, "check", "--cwd", GOOD, "--no-color", "Bash", "# a\\n# b\\nrm x")
    assert code == 1 and out.startswith("DENY")


def test_test_command_passes_on_good_example(capsys):
    code, out, _ = run_cli(capsys, "test", os.path.join(GOOD, "policy.lintel"), "--cwd", GOOD, "--no-color")
    assert code == 0, out
    assert "0 failed" in out


def test_test_command_fails_on_weak_example(capsys):
    code, out, _ = run_cli(capsys, "test", os.path.join(WEAK, "policy.lintel"), "--cwd", WEAK, "--no-color")
    assert code == 1
    assert "FAIL" in out and "git -C . push origin main" in out


def test_test_json_output(capsys):
    code, out, _ = run_cli(capsys, "test", os.path.join(WEAK, "policy.lintel"), "--cwd", WEAK, "--format", "json")
    doc = json.loads(out)
    assert doc["failed"] >= 1 and doc["results"][0]["source"].endswith("policy.lintel")


def test_audit_good_is_clean_and_weak_fails(capsys):
    assert run_cli(capsys, "audit", "--cwd", GOOD, "--no-color")[0] == 0
    code, out, _ = run_cli(capsys, "audit", "--cwd", WEAK, "--no-color")
    assert code == 1 and "LNT006" in out and "LNT004" in out


def test_audit_fail_on_levels(capsys):
    assert run_cli(capsys, "audit", "--cwd", WEAK, "--fail-on", "never", "--no-color")[0] == 0


def test_probe_good_passes_and_weak_fails(capsys):
    assert run_cli(capsys, "probe", "--cwd", GOOD, "--no-color")[0] == 0
    code, out, _ = run_cli(capsys, "probe", "--cwd", WEAK, "--no-color")
    assert code == 1 and "HIGH" in out and "git -C . push" in out


def test_probe_json_and_fail_on_never(capsys):
    code, out, _ = run_cli(capsys, "probe", "--cwd", WEAK, "--format", "json", "--fail-on", "never")
    doc = json.loads(out)
    assert code == 0 and doc["high"] > 0 and doc["findings"][0]["tier"] in ("documented", "derived", "reported", "heuristic")


def test_probe_mode_bypass_makes_good_example_fail(capsys):
    code, out, _ = run_cli(capsys, "probe", "--cwd", GOOD, "--mode", "bypassPermissions", "--no-color")
    assert code == 1


def test_probe_accept_file(capsys, tmp_path):
    accept = tmp_path / "accept.json"
    accept.write_text(json.dumps({"accepted": [{"rule": "Bash(git push *)", "probe": "*", "reason": "pushes are reviewed in CI"}]}))
    code, out, _ = run_cli(capsys, "probe", "--cwd", WEAK, "--accept", str(accept), "--format", "json", "--fail-on", "never")
    doc = json.loads(out)
    assert not [f for f in doc["findings"] if f["rule"] == "Bash(git push *)"]
    assert doc["accepted"] and doc["accepted"][0]["reason"] == "pushes are reviewed in CI"


def test_sarif_outputs_are_valid_json_with_locations(capsys):
    code, out, _ = run_cli(capsys, "audit", "--cwd", WEAK, "--format", "sarif", "--fail-on", "never")
    doc = json.loads(out)
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0" and run["tool"]["driver"]["name"] == "Lintel"
    first = run["results"][0]
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("settings.json")
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    code, out, _ = run_cli(capsys, "probe", "--cwd", WEAK, "--format", "sarif", "--fail-on", "never")
    assert json.loads(out)["runs"][0]["results"]


def test_init_prints_and_writes_snapshot(capsys, tmp_path):
    code, out, _ = run_cli(capsys, "init", "--cwd", GOOD)
    assert code == 0 and "deny  Bash: rm target" in out
    target = tmp_path / "policy.lintel"
    assert run_cli(capsys, "init", "--cwd", GOOD, "-o", str(target))[0] == 0
    assert run_cli(capsys, "init", "--cwd", GOOD, "-o", str(target))[0] == 2  # refuses to overwrite
    assert run_cli(capsys, "init", "--cwd", GOOD, "-o", str(target), "--force")[0] == 0
    assert run_cli(capsys, "test", str(target), "--cwd", GOOD)[0] == 0  # a snapshot passes against itself


def test_missing_settings_is_a_usage_error(capsys, tmp_path):
    code, out, err = run_cli(capsys, "audit", "--cwd", str(tmp_path))
    assert code == 2 and "no settings files found" in err and "Traceback" not in err


def test_invalid_json_is_a_clear_error(capsys, tmp_path):
    d = tmp_path / ".claude"
    d.mkdir()
    (d / "settings.json").write_text("{ nope")
    code, _, err = run_cli(capsys, "audit", "--cwd", str(tmp_path))
    assert code == 2 and "invalid JSON" in err and "line 1" in err


def test_bad_test_file_is_a_usage_error(capsys, tmp_path):
    bad = tmp_path / "bad.lintel"
    bad.write_text("maybe Bash: ls\n")
    code, _, err = run_cli(capsys, "test", str(bad), "--cwd", GOOD)
    assert code == 2 and "bad.lintel:1" in err


def test_test_without_file_is_a_usage_error(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, _, err = run_cli(capsys, "test", "--cwd", GOOD)
    assert code == 2 and "policy.lintel" in err


def test_explicit_settings_file_and_default_mode(capsys, tmp_path):
    f = tmp_path / "mine.json"
    f.write_text(json.dumps({"permissions": {"defaultMode": "dontAsk", "allow": ["Bash(npm test)"]}}))
    code, out, _ = run_cli(capsys, "check", "--cwd", str(tmp_path), "--settings", str(f), "--no-color", "Bash", "make")
    assert out.startswith("DENY") and "dontAsk" in out


def test_local_settings_are_merged(capsys, tmp_path):
    cwd = project(tmp_path, {"permissions": {"deny": ["Bash(rm *)"]}})
    (tmp_path / ".claude" / "settings.local.json").write_text(json.dumps({"permissions": {"deny": ["Bash(curl *)"]}}))
    assert run_cli(capsys, "check", "--cwd", cwd, "Bash", "rm x")[0] == 1
    assert run_cli(capsys, "check", "--cwd", cwd, "Bash", "curl x")[0] == 1


def test_invalid_rule_entries_do_not_crash(capsys, tmp_path):
    cwd = project(tmp_path, {"permissions": {"deny": ["Bash()", 5, "mcp__a__b(x)", "Bash(rm *)"]}})
    code, out, _ = run_cli(capsys, "audit", "--cwd", cwd, "--no-color", "--fail-on", "never")
    assert "LNT001" in out
    assert run_cli(capsys, "check", "--cwd", cwd, "Bash", "rm x")[0] == 1
