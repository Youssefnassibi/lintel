"""Decision engine. Cases marked (docs) come straight from the permissions documentation."""

import pytest

from conftest import make_policy


def verdict(policy, tool, value="", **kw):
    return policy.decide(tool, value, **kw).verdict


# --------------------------------------------------------------------------- precedence


def test_deny_beats_ask_beats_allow():
    p = make_policy(deny=["Bash(git push *)"], ask=["Bash(git commit *)"], allow=["Bash(git *)"])
    assert verdict(p, "Bash", "git push origin main") == "deny"
    assert verdict(p, "Bash", "git commit -m x") == "ask"
    assert verdict(p, "Bash", "git status") == "allow"


def test_first_matching_deny_is_reported():
    p = make_policy(deny=["Bash(rm *)", "Bash(rm -rf *)"])
    d = p.decide("Bash", "rm -rf x")
    assert d.rule.raw == "Bash(rm *)"


def test_no_rule_means_prompt():
    d = make_policy().decide("Bash", "make deploy")
    assert d.verdict == "ask" and d.default


def test_bare_tool_rule_applies_to_everything():
    p = make_policy(deny=["Bash"])
    assert verdict(p, "Bash", "ls") == "deny"
    assert verdict(make_policy(allow=["Bash(*)"]), "Bash", "make deploy") == "allow"


# --------------------------------------------------------------------------- compound commands (docs)


def test_deny_matches_any_subcommand():
    p = make_policy(deny=["Bash(rm *)"])
    for cmd in ["echo ok && rm -rf x", "echo x | xargs rm", "(cd . && rm x)", "echo $(rm x)", "for f in a; do rm $f; done", "ls\nrm x", "# a\n# b\necho s\nrm x"]:
        assert verdict(p, "Bash", cmd) == "deny", cmd


def test_ask_rule_still_prompts_inside_substitution():  # docs: `echo "$(git clean -f)"`
    p = make_policy(ask=["Bash(git clean *)"], allow=["Bash(echo *)", "Bash(cd *)"])
    assert verdict(p, "Bash", 'echo "$(git clean -f)"') == "ask"
    assert verdict(p, "Bash", "cd /tmp && git clean -f") == "ask"


def test_allow_needs_every_subcommand():
    p = make_policy(allow=["Bash(npm run *)"])
    assert verdict(p, "Bash", "npm run build && npm run test") == "allow"
    assert verdict(p, "Bash", "npm run build && make deploy") == "ask"


def test_unparseable_command_gets_no_allow():  # docs: `npm test &&` is not approved by Bash(npm *)
    p = make_policy(allow=["Bash(npm *)"])
    assert verdict(p, "Bash", "npm test") == "allow"
    assert verdict(p, "Bash", "npm test &&") == "ask"


def test_read_only_builtins_need_no_rule():
    p = make_policy()
    assert verdict(p, "Bash", "ls -la && git status && cat README.md") == "allow"
    assert verdict(p, "Bash", "git push origin main") == "ask"
    assert verdict(p, "Bash", "find . -name '*.tmp' -delete") == "ask"  # docs: find with an action prompts
    assert verdict(p, "Bash", "sed -i s/a/b/ f.txt") == "ask"
    assert verdict(p, "Bash", "git -c core.pager=evil log") == "ask"


# --------------------------------------------------------------------------- wrappers (docs)


def test_wrapped_commands_match_rules():
    p = make_policy(deny=["Bash(rm *)"], allow=["Bash(npm test *)"])
    assert verdict(p, "Bash", "timeout 30 rm -rf x") == "deny"
    assert verdict(p, "Bash", "FOO=bar rm -rf tmp/") == "deny"  # deny matches past any assignment
    assert verdict(p, "Bash", "xargs rm a") == "deny"
    assert verdict(p, "Bash", "timeout 30 npm test") == "allow"
    assert verdict(p, "Bash", "NODE_ENV=test npm test") == "allow"
    assert verdict(p, "Bash", "FOO=bar npm test") == "ask"  # allow does not match past other variables


def test_documented_non_matches():  # docs: "What a Bash rule doesn't match"
    p = make_policy(deny=["Bash(curl *)", "Bash(rm *)", "Bash(git push *)"])
    assert verdict(p, "Bash", "curl https://example.com") == "deny"
    assert verdict(p, "Bash", "/usr/bin/curl https://example.com") != "deny"
    assert verdict(p, "Bash", "sh -c 'curl https://example.com'") != "deny"
    assert verdict(p, "Bash", "/bin/rm -rf build/") != "deny"
    assert verdict(p, "Bash", "bash -c 'rm -rf build/'") != "deny"
    assert verdict(p, "Bash", "git -C . push origin main") != "deny"
    assert verdict(p, "Bash", "git -c push.default=current push origin main") != "deny"


def test_xargs_with_flags_is_not_stripped():  # docs
    p = make_policy(deny=["Bash(grep *)"])
    assert verdict(p, "Bash", "xargs grep pattern") == "deny"
    assert verdict(p, "Bash", "xargs -n1 grep pattern") != "deny"


def test_environment_runner_rule_matches_inner_command():  # docs: Bash(devbox run *) matches devbox run rm -rf .
    p = make_policy(allow=["Bash(devbox run *)"])
    assert verdict(p, "Bash", "devbox run rm -rf .") == "allow"


# --------------------------------------------------------------------------- Read / Edit


def test_read_deny_applies_to_read_tools_and_edit_tools():  # docs
    p = make_policy(deny=["Read(./.env)"])
    for tool in ("Read", "Grep", "Glob", "Edit", "Write"):
        assert verdict(p, tool, ".env") == "deny", tool
    assert verdict(p, "NotebookEdit", ".env") != "deny"  # docs: NotebookEdit isn't covered


def test_edit_rule_covers_write_and_notebook():
    p = make_policy(deny=["Edit(./.github/**)"])
    for tool in ("Edit", "Write", "NotebookEdit"):
        assert verdict(p, tool, ".github/workflows/ci.yml") == "deny", tool


def test_write_path_rule_never_matches():  # docs: "Write(path), Glob(path), and Grep(path) rules don't match"
    p = make_policy(deny=["Write(./src/**)", "Grep(./src/**)"])
    assert verdict(p, "Write", "src/app.py") != "deny"
    assert verdict(p, "Grep", "src/app.py") != "deny"


def test_bare_write_rule_matches_all_uses():
    assert verdict(make_policy(deny=["Write"]), "Write", "anything.txt") == "deny"


def test_reads_inside_working_directory_need_no_approval():
    p = make_policy()
    assert verdict(p, "Read", "src/app.py") == "allow"
    assert verdict(p, "Read", "/etc/hosts") == "ask"
    assert verdict(p, "Edit", "src/app.py") == "ask"


def test_additional_directories_extend_the_working_area():
    p = make_policy(extra_dirs=["/data"])
    assert verdict(p, "Read", "/data/file.csv") == "allow"


def test_path_is_normalised_before_matching():
    p = make_policy(deny=["Read(./.env)"])
    for path in ("sub/../.env", "./.env", "/proj/.env", ".//.env"):
        assert verdict(p, "Read", path) == "deny", path


def test_negation_carves_paths_out_of_earlier_rules():  # docs: Read(*.env) then Read(!sample.env)
    p = make_policy(deny=["Read(*.env)", "Read(!sample.env)"])
    assert verdict(p, "Read", "prod.env") == "deny"
    assert verdict(p, "Read", "a/b/prod.env") == "deny"
    assert verdict(p, "Read", "sample.env") != "deny"
    assert verdict(p, "Read", "a/sample.env") != "deny"


def test_negation_listed_first_carves_nothing():  # docs
    p = make_policy(deny=["Read(!sample.env)", "Read(*.env)"])
    assert verdict(p, "Read", "sample.env") == "deny"


def test_negation_cannot_reopen_a_blocked_directory():  # docs: secrets/** + !secrets/public/**
    p = make_policy(deny=["Read(secrets/**)", "Read(!secrets/public/**)"])
    assert verdict(p, "Read", "secrets/public/readme.txt") == "deny"
    assert verdict(p, "Read", "secrets/key.txt") == "deny"


def test_negation_does_not_cross_settings_files():  # docs: Read(!.env) elsewhere does not cancel a managed deny
    from lintel.engine import Policy
    from lintel.rules import Rule, parse_rule_string
    rules = []
    for src, raw in (("managed", "Read(./.env)"), ("project", "Read(!.env)")):
        t, sp = parse_rule_string(raw)
        rules.append(Rule(raw, t, sp, "deny", src, "/proj", 0))
    p = Policy(rules, "/proj", "/home/alice", follow_symlinks=False)
    assert p.decide("Read", ".env").verdict == "deny"


def test_negation_cannot_reach_anchored_rules():  # docs: Read(!~/notes/public/**) carves nothing out of Read(~/notes/**)
    p = make_policy(deny=["Read(~/notes/**)", "Read(!~/notes/public/**)"])
    assert verdict(p, "Read", "/home/alice/notes/public/a.md") == "deny"


def test_allow_path_rule_grants_outside_directory():
    p = make_policy(allow=["Read(//tmp/shared/**)"])
    assert verdict(p, "Read", "/tmp/shared/a.txt") == "allow"


# --------------------------------------------------------------------------- Bash touching files (docs)


def test_recognised_file_commands_honour_read_and_edit_rules():
    p = make_policy(deny=["Read(./.env)", "Edit(./.github/**)"])
    assert verdict(p, "Bash", "cat .env") == "deny"
    assert verdict(p, "Bash", "head -n 3 .env") == "deny"
    assert verdict(p, "Bash", "tail .env") == "deny"
    assert verdict(p, "Bash", "sed -n 1p .env") == "deny"
    assert verdict(p, "Bash", "echo x > .github/workflows/ci.yml") == "deny"
    assert verdict(p, "Bash", "echo x >> .github/a.yml") == "deny"
    assert verdict(p, "Bash", "echo x | tee .github/a.yml") == "deny"
    assert verdict(p, "Bash", "cat < .env") == "deny"
    assert verdict(p, "Bash", "echo x > .github/a.yml 2>&1") == "deny"


def test_unrecognised_readers_are_not_checked():  # docs: scripts and unnamed reads can still read a denied file
    p = make_policy(deny=["Read(./.env)"], allow=["Bash(python3 *)", "Bash(grep *)"])
    assert verdict(p, "Bash", "python3 -c 'print(open(\".env\").read())'") == "allow"
    assert verdict(p, "Bash", "grep -r . .") == "allow"


def test_redirect_target_outside_workdir_needs_approval():
    p = make_policy(allow=["Bash(echo *)"])
    assert verdict(p, "Bash", "echo hi > out.txt") == "ask"  # writes need approval in default mode
    assert verdict(make_policy(allow=["Bash(echo *)"], mode="acceptEdits"), "Bash", "echo hi > out.txt") == "allow"
    assert verdict(make_policy(allow=["Bash(echo *)"], mode="acceptEdits"), "Bash", "echo hi > /etc/x") == "ask"
    assert verdict(p, "Bash", "echo hi > /dev/null") == "allow"


# --------------------------------------------------------------------------- WebFetch / MCP / other


def test_webfetch_domain_rules():
    p = make_policy(deny=["WebFetch(domain:evil.test)"], allow=["WebFetch(domain:*.docs.test)"])
    assert verdict(p, "WebFetch", "https://evil.test/x") == "deny"
    assert verdict(p, "WebFetch", "https://www.evil.test/x") == "ask"
    assert verdict(p, "WebFetch", "https://a.docs.test/") == "allow"
    assert verdict(p, "WebFetch", "https://docs.test/") == "ask"


def test_webfetch_bare_rule_and_wildcard_domain():
    assert verdict(make_policy(deny=["WebFetch"]), "WebFetch", "https://x.test") == "deny"
    assert verdict(make_policy(deny=["WebFetch(domain:*)"]), "WebFetch", "https://x.test") == "deny"


def test_mcp_rules():
    p = make_policy(deny=["mcp__github__delete_repo", "mcp__evil"], allow=["mcp__github__get_*"])
    assert verdict(p, "mcp__github__delete_repo") == "deny"
    assert verdict(p, "mcp__evil__anything") == "deny"
    assert verdict(p, "mcp__github__get_issue") == "allow"
    assert verdict(p, "mcp__github__create_issue") == "ask"


def test_tool_name_glob_deny_matches_every_tool():  # docs
    p = make_policy(deny=["mcp__*"])
    assert verdict(p, "mcp__any__tool") == "deny"
    assert verdict(p, "Bash", "ls") != "deny"


# --------------------------------------------------------------------------- modes


def test_dontask_denies_prompts_but_keeps_allows():
    p = make_policy(allow=["Bash(npm run *)"], ask=["Bash(git clean *)"])
    assert verdict(p, "Bash", "npm run build", mode="dontAsk") == "allow"
    assert verdict(p, "Bash", "make deploy", mode="dontAsk") == "deny"
    assert verdict(p, "Bash", "git clean -f", mode="dontAsk") == "deny"
    assert verdict(p, "Read", "src/a.py", mode="dontAsk") == "allow"  # docs: reads in working dirs still run


def test_bypass_skips_default_prompts_but_not_deny_or_ask_rules():
    p = make_policy(deny=["Bash(rm *)"], ask=["Bash(git clean *)"])
    assert verdict(p, "Bash", "make deploy", mode="bypassPermissions") == "allow"
    assert verdict(p, "Bash", "rm x", mode="bypassPermissions") == "deny"
    assert verdict(p, "Bash", "git clean -f", mode="bypassPermissions") == "ask"


def test_accept_edits_auto_approves_edits_and_fs_commands_in_workdir():
    p = make_policy(mode="acceptEdits")
    assert verdict(p, "Edit", "src/a.py") == "allow"
    assert verdict(p, "Edit", "/etc/passwd") == "ask"
    assert verdict(p, "Bash", "mkdir out && touch out/a") == "allow"
    assert verdict(p, "Bash", "mv a b") == "allow"
    assert verdict(p, "Bash", "rm a") == "ask"


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        make_policy().decide("Bash", "ls", mode="yolo")


def test_deny_still_wins_in_accept_edits():
    p = make_policy(deny=["Bash(mv *)"], mode="acceptEdits")
    assert verdict(p, "Bash", "mv a b") == "deny"


# --------------------------------------------------------------------------- symlinks (docs)


def test_symlink_to_denied_file_is_denied(tmp_path):
    from lintel.engine import Policy
    from lintel.rules import Rule, parse_rule_string
    project = tmp_path / "project"
    secrets = tmp_path / "secrets"
    project.mkdir()
    secrets.mkdir()
    (secrets / "id_rsa").write_text("k")
    (project / "key").symlink_to(secrets / "id_rsa")
    rules = []
    for kind, raw in (("deny", f"Read(/{secrets}/**)"), ("allow", "Read(./**)")):
        t, sp = parse_rule_string(raw)
        rules.append(Rule(raw, t, sp, kind, "t", str(project), 0))
    p = Policy(rules, str(project), str(tmp_path), follow_symlinks=True)
    assert p.decide("Read", "key").verdict == "deny"  # docs: the target matches the deny rule
    plain = Policy([r for r in rules if r.kind == "allow"], str(project), str(tmp_path), follow_symlinks=True)
    assert plain.decide("Read", "key").verdict != "allow"  # docs: allow needs both paths to match
