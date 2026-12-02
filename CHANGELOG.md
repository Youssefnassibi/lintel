# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project follows [Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may change behaviour, and say so here).

## [Unreleased]

## [0.1.0] - 2026-12-02

First public version.

### Added
- Permission engine for Claude Code settings: deny/ask/allow precedence, Bash wildcards, compound-command splitting, wrapper stripping, Read/Edit gitignore-style path rules with anchors, `!` negation and symlink handling, WebFetch domains, MCP tool names, permission modes.
- `lintel check`, `lintel test` (the `.lintel` test language), `lintel probe` (bypass search with confidence tiers), `lintel audit` (15 static checks), `lintel init` (snapshot tests).
- Text, JSON and SARIF output; exit codes for CI; accepted-risks file for the probe.
- Sandbox awareness for file and network probes (`sandbox.enabled`, `sandbox.allowUnsandboxedCommands`).
- GitHub Action (`action.yml`) and examples (`examples/project-good`, `examples/project-weak`).
- Documentation: usage, model, rules reference, architecture, community notes.
- 250+ automated tests built from the tables in the official documentation and from public issue reports.

### Known limitations
- Claude Code only; POSIX paths only (Windows is not supported yet).
- Not published on PyPI; install from GitHub.
- Lintel simulates the documented behaviour; see `docs/MODEL.md` for approximations and what is not modelled.

[Unreleased]: https://github.com/Youssefnassibi/lintel/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Youssefnassibi/lintel/releases/tag/v0.1.0
