# Contributing to Lintel

Thanks for helping. Lintel is small on purpose, so most contributions are small too.
By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to help, easiest first

1. **Report a model mismatch.** The documentation says X (or Claude Code does X) and Lintel says Y. Use the *Model mismatch* issue template and include the rule, the call, what Lintel printed, and your evidence (doc link, Claude Code version, what you observed).
2. **Add a probe.** A new wrapper, equivalent program, global option or file channel is a JSON entry, no code. See below.
3. **Add a documented-table test.** Find a row or example in the permissions documentation that has no test, and add it to `tests/test_matchers.py` or `tests/test_engine.py`.
4. **Fix an issue labelled `good first issue`.**
5. **Improve the docs.** Anything that confused you is a bug in the docs.

## Development setup

```bash
git clone https://github.com/Youssefnassibi/lintel
cd lintel
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest                              # the whole suite, a few seconds
python scripts/update_demos.py      # regenerate command output shown in the docs
```

No other dependency is needed or accepted: Lintel's runtime is standard library only.

## Ground rules

- **Cite the documentation.** Behaviour in `engine.py`, `matchers.py` or `shellparse.py` must trace to the Claude Code permissions documentation or a public issue. Put the claim in `docs/MODEL.md`; where the text is silent, choose the conservative direction and list it under "Approximations".
- **Every probe has a tier and a reason.** `documented`, `derived`, `reported` or `heuristic`, and a one-line `why` a reader can check. Prefer a lower tier to an overclaim.
- **Never execute what you analyse.** No `subprocess`, `eval`, `exec`, or shelling out in `src/`. Reviewers will reject it.
- **No fabricated evidence.** No invented issue numbers, benchmark figures, stars or usage claims anywhere in the repository.
- **Tests with the change.** A bug fix starts with a failing test. Keep the suite deterministic and offline.
- **Python 3.9 compatible** (no `X | Y` in runtime annotations, no `match`); CI runs 3.9 to 3.13.

## Add a probe

Probes live in [`src/lintel/data/equivalents.json`](src/lintel/data/equivalents.json). Example: Lintel did not know that `doas` can run a command like `sudo` does.

1. Open the file and find `runner_wrappers`.
2. Add an entry (ids are unique inside their list):

   ```json
   { "id": "doas", "template": "doas {cmd}", "tier": "derived",
     "why": "`doas` is not in the fixed wrapper list" }
   ```

   `{cmd}` is the sample command; `{cmd_q}` is the same command shell-quoted for `-c` style wrappers.
3. Check it: `lintel probe --cwd examples/project-weak --all | grep doas`.
4. Add a case to `tests/test_probe.py` if the family has special behaviour; the generic data test already checks the shape.
5. If the output shown in the README changed, run `python scripts/update_demos.py`.

Other lists work the same way: `path_forms`, `quote_forms`, `global_options` (per program), `program_equivalents` (per program or "program subcommand"), `read_channels`, `write_channels`, `network_channels`, `webfetch_forms`.

## Add an audit check

Add a branch to `audit()` in `src/lintel/audit.py` with the next `LNT` id, a section titled `### LNTxxx` in `docs/RULES.md` (a test enforces that the two match), and tests in `tests/test_audit.py` for both the positive case and a nearby case that must **not** trigger.

## Pull requests

- Branch from `main`, one logical change per PR, a short description of *why*.
- Run `pytest` and `python scripts/update_demos.py --check` before pushing.
- Update `CHANGELOG.md` under `[Unreleased]` for anything a user could notice.
- Be patient: this is a volunteer project. A maintainer will review when they can, and silence is not rejection.

## Commit messages

Imperative mood, subject under 72 characters, a body explaining the reason when it is not obvious.

## Labels

`bug`, `model-mismatch`, `probe`, `audit`, `docs`, `enhancement`, `good first issue`, `help wanted`, `question`, `needs-evidence`, `wontfix`. The definitions are in [`.github/labels.yml`](.github/labels.yml).
