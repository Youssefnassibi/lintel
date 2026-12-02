import pytest

from conftest import make_policy
from lintel.testfile import Case, PolicyFileError, parse, run


def test_parse_basic():
    cases = parse("# c\n\ndeny Bash: rm -rf x\nallow Read: src/a.py\nask mcp__a__b\nnot-allow WebFetch: https://x.test\n")
    assert [(c.expect, c.tool, c.value) for c in cases] == [
        ("deny", "Bash", "rm -rf x"), ("allow", "Read", "src/a.py"), ("ask", "mcp__a__b", ""), ("not-allow", "WebFetch", "https://x.test")]
    assert [c.line for c in cases] == [3, 4, 5, 6]


def test_mode_directive_applies_to_following_lines():
    cases = parse("deny Bash: a\nmode acceptEdits\nallow Bash: b\n")
    assert [c.mode for c in cases] == [None, "acceptEdits"]


def test_escaped_newline_becomes_a_newline():
    assert parse("deny Bash: # c\\nrm x")[0].value == "# c\nrm x"


def test_colons_inside_the_input_are_kept():
    assert parse("deny WebFetch: https://x.test:8443/a")[0].value == "https://x.test:8443/a"


@pytest.mark.parametrize("text", ["maybe Bash: ls", "deny", "mode yolo", "deny Bash ls extra: x y"])
def test_parse_errors(text):
    with pytest.raises(PolicyFileError):
        parse(text, "f.lintel")


def test_error_mentions_file_and_line():
    with pytest.raises(PolicyFileError) as exc:
        parse("deny Bash: ls\nbogus Bash: ls", "policy.lintel")
    assert "policy.lintel:2" in str(exc.value)


def test_run_reports_pass_and_fail():
    p = make_policy(deny=["Bash(rm *)"])
    report = run(p, parse("deny Bash: rm x\nallow Bash: rm x\nnot-allow Bash: make\nask Bash: make\n"))
    assert [r.passed for r in report.results] == [True, False, True, True]
    assert not report.ok and len(report.failed) == 1


def test_run_uses_case_mode_then_default_mode():
    p = make_policy()
    report = run(p, parse("ask Bash: make\nmode dontAsk\ndeny Bash: make\n"))
    assert report.ok
    assert run(p, parse("deny Bash: make"), default_mode="dontAsk").ok
