# Dexmond Security Gate (GitHub Action)

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Dexmond%20Security%20Gate-blue.svg?logo=github)](https://github.com/marketplace/actions/dexmond-security-gate)
[![CI](https://github.com/Dexmond-Technologies/dexmond-gate-action/actions/workflows/ci.yml/badge.svg)](https://github.com/Dexmond-Technologies/dexmond-gate-action/actions/workflows/ci.yml)
[![npm @dexmond/sdk](https://img.shields.io/npm/v/@dexmond/sdk.svg)](https://www.npmjs.com/package/@dexmond/sdk)
[![npm @dexmond/mcp-server](https://img.shields.io/npm/v/@dexmond/mcp-server.svg)](https://www.npmjs.com/package/@dexmond/mcp-server)
[![PyPI dexmond-sdk](https://img.shields.io/pypi/v/dexmond-sdk.svg)](https://pypi.org/project/dexmond-sdk/)

Zero-dependency GitHub Action (**[live on GitHub Marketplace](https://github.com/marketplace/actions/dexmond-security-gate)**) that blocks leaked credentials (62 DLP detectors), 17-CWE static vulnerabilities, SQL injection sinks, `COPY ... PROGRAM` RCE, permissive `USING (true)` policies, missing PostgreSQL/Supabase `ENABLE/FORCE ROW LEVEL SECURITY`, and MCP `2025-06-18` tool-poisoning directly in Pull Requests.

- **Inline PR Diff Annotations** (`::error` / `::warning`) on offending files
- **SARIF 2.1.0 Output** for native **GitHub Security -> Code Scanning**
- **Automatic PR Summary Comment** (single upserted comment when `github_token` is provided)
- **Zero-Key `demo_mode`** to try immediately on any PR

## Quick Start (Production + Code Scanning SARIF)

```yaml
name: Dexmond Security Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: Dexmond-Technologies/dexmond-gate-action@v1
        with:
          api_key: ${{ secrets.DEXMOND_API_KEY }}
          scan_paths: "sql,src"
          sarif_output: "dexmond-gate.sarif"
          github_token: ${{ secrets.GITHUB_TOKEN }}
          fail_on_findings: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: dexmond-gate.sarif
```

Get a free API key with **€5.00 Welcome Credits (5,000 credits)** at [dexmond.com/register.php](https://dexmond.com/register.php).

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `api_key` | No* | `""` | Dexmond `dx_live_...` API key (*required unless `demo_mode: "true"`). |
| `scan_paths` | No | `.` | Comma-separated files or directories to scan. |
| `fail_on_findings` | No | `true` | Exit non-zero if secrets or unsafe SQL are found. |
| `sarif_output` | No | `dexmond-gate.sarif` | Output path for SARIF 2.1.0 file. |
| `github_token` | No | `""` | Pass `${{ secrets.GITHUB_TOKEN }}` to upsert a PR summary comment. |
| `demo_mode` | No | `false` | Set `"true"` to preview via public `/api/demo.php` with no API key. |

## Links
- [Dexmond Integrations & 1-Click Cursor MCP](https://dexmond.com/integrations.html)
- [Dexmond SDKs & MCP Server (`dexmond-sdk`)](https://github.com/Dexmond-Technologies/dexmond-sdk)
- [Runnable Recipes (`dexmond-cookbook`)](https://github.com/Dexmond-Technologies/dexmond-cookbook)
