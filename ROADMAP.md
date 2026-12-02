# Roadmap

This is a list of intentions, not promises, and it has no dates. Priorities follow what real users report.
Items marked **good first issue** exist as labelled GitHub issues.

## Now (0.1.x): make the Claude Code model trustworthy

- Report and fix every case where Lintel disagrees with Claude Code's documented behaviour (the `model-mismatch` label).
- Grow the probe data from real incidents and public reports, each with a tier and a justification.
- Windows path support (`C:\` normalisation as documented). **good first issue**
- More documented-table regression tests, for example the `Agent(...)` and `Skill(...)` specifier forms. **good first issue**
- Publish a tagged release and pin the GitHub Action to it.

## Next (0.2): workflow

- `lintel diff OLD NEW`: show which calls change verdict between two settings files, for pull-request review.
- `lintel hook`: generate a `PreToolUse` hook that enforces deny rules on the *whole* command text (the layer the documentation recommends for hard guarantees), tested with the same corpus.
- Pre-commit hook definition.
- Managed-settings and multi-file precedence, once it is specified well enough to model without guessing.
- PyPI release (name availability to be checked first).

## Later: other agents

- An adapter seam so other coding agents with allow/deny rule files (Codex CLI, Gemini CLI, Cursor, ...) can reuse the test language, probe runner and reports. Each adapter must be written from that agent's documentation, with the same tiers.

## Not planned

- Executing commands to "verify" a bypass. Lintel stays a static simulator.
- Telemetry of any kind.
- Anything that implies Lintel makes rules a security boundary. It finds where they are weaker than expected.
