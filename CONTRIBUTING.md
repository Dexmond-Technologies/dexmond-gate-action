# Contributing to Dexmond Open Source

Thank you for helping improve Dexmond developer tooling!

## Guidelines
1. Keep runtime dependencies at **zero** in `@dexmond/sdk`, `@dexmond/mcp-server`, `dexmond-sdk`, and `dexmond-gate-action`.
2. Never commit real API keys, tokens, or customer PII in tests or recipes (use synthetic examples or `--demo` mode).
3. Run the repository's CI test scripts locally before opening a Pull Request.
4. For security-sensitive reports, follow `SECURITY.md`.
