# Contributing

Use Python 3.11+ in an isolated environment. Install the local project in editable mode with `python -m pip install -e ".[dev]"`, then run `ruff check .`, `ruff format --check .`, `mypy src`, and `pytest --cov=agentguard` before submitting a change.

New detectors belong in a bundled rule pack; give each rule a stable ID, a fixed evidence label and specific remediation. Add synthetic positive, negative and redaction cases. Avoid real credentials, source-derived evidence, unbounded input processing, and anything that executes a scanned file. Update `docs/architecture.md` and all five READMEs if coverage or usage changes. Explain the user impact and include test results in your pull request. See [community expectations](CODE_OF_CONDUCT.md).
