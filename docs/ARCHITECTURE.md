# Architecture

Lintel is a pure-standard-library Python package (3.9+) that evaluates permission policies as data.
It has one rule: **it never executes, or even resolves, anything it is asked about** (the one exception
is `os.path.realpath` on paths that exist, to follow symlinks as the documentation describes).

```
 settings JSON ──► rules.py ──► Rule objects ─┐
                                              ▼
 tool call ──► shellparse.py ──► sub-commands ──► engine.py ──► Decision(verdict, reason, rule, trace)
              matchers.py ◄───── specifiers ─────┘                 ▲
              readonly.py                                          │
                                       ┌───────────────────────────┤
                       testfile.py ────┤  probe.py ◄── data/equivalents.json
                       (expectations)  │  audit.py (static checks)
                                       ▼
                                  report.py (text / JSON / SARIF) ◄── cli.py
```

| Module | Responsibility |
| --- | --- |
| `rules.py` | Parse `"Tool(specifier)"` strings, load and classify settings files (project, local, user, managed, explicit), keep each rule's source and anchor |
| `shellparse.py` | Split a command into sub-commands (operators, newlines, substitutions, subshells, heredocs, comments), tokenise with quote handling, extract redirections, strip documented wrappers |
| `matchers.py` | Bash wildcard matching, gitignore-style path patterns with Claude Code anchors, `!` negation, domain and MCP tool-name matching |
| `readonly.py` | The built-in read-only command set |
| `engine.py` | `Policy.decide(tool, input, mode)`: precedence, per-tool logic, modes. Returns a `Decision` with a trace |
| `testfile.py` | The `.lintel` test language |
| `probe.py` | Derive a sample call from a rule, generate variants from data, judge them with the engine |
| `audit.py` | Static checks that need no variants |
| `report.py` | Output formats |
| `cli.py` | Argument parsing and exit codes |
| `data/equivalents.json` | Every probe, with its tier and a one-line justification |

## Design decisions

1. **Policy simulation, not execution.** A security tool that runs the commands it judges is a liability. All matching is string and path logic.
2. **The documentation is the specification.** Behaviour is implemented from the official text and every documented table row is a test (`tests/test_matchers.py`, `tests/test_engine.py`). Where the text is silent Lintel is conservative and says so in [MODEL.md](MODEL.md).
3. **Data-driven probes.** Contributors add equivalents, wrappers and channels in JSON with a tier and a reason; a test checks the file is well formed. Code changes are only needed for new *kinds* of variant.
4. **Honest confidence.** Findings carry a tier; docs and output say "according to the documented model".
5. **No dependencies.** `pip install` must work offline and in locked-down CI.
6. **Stable machine output.** `--format json` and `--format sarif` are tested; exit codes are `0` ok, `1` findings or failed tests, `2` usage error.

## Testing strategy

- `tests/test_matchers.py`, `tests/test_shellparse.py`, `tests/test_engine.py`: documentation tables and issue regressions.
- `tests/test_probe.py`, `tests/test_audit.py`: generators, severities, sandbox handling, accepted risks.
- `tests/test_cli.py`: end-to-end through `main()` against `examples/`, including error paths.
- `tests/test_docs.py`: README and docs output blocks equal real output; every audit rule id is documented.
- CI runs the suite on Python 3.9 to 3.13 and runs Lintel on its own examples through the GitHub Action.

## Extending

- **A new probe:** add an entry to the right list in `equivalents.json` (see [CONTRIBUTING.md](../CONTRIBUTING.md#add-a-probe)).
- **A new audit check:** add a function branch in `audit.py` with the next `LNT` id, a section in `RULES.md`, and tests.
- **Another agent** (Cursor, Codex CLI, Gemini CLI, ...): the intended seam is a new engine behind the same `Policy.decide` signature plus its own `data/` file; the CLI, test language and reports are agent-neutral. This is on the [roadmap](../ROADMAP.md), not implemented.
