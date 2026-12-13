# Dexmond Security Gate (GitHub Action)

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Dexmond%20Security%20Gate-blue.svg?logo=github)](https://github.com/marketplace/actions/dexmond-security-gate)
[![Dexmond MCP Security: Grade A (100/100)](https://api.dexmond.com/v1/mcp/badge.svg?token=eyJ2IjoxLCJzIjoiZGV4bW9uZC11bmlmaWVkLW1jcCIsInZlciI6IjEuNC4wLWNvbW1lcmNpYWwiLCJnIjoiQSIsInNjIjoxMDAsInRjIjoyNSwiZmMiOjAsInZkIjoicGFzcyIsImgiOiIzYzZhOGJlODRjMTNmYTAxIiwiaWF0IjoxNzk3MTI4MTkyfQ.PyC2RRfavpXFVyMwhfmtwDVY3xx9jPRSsS0kf1C3hBI)](https://dexmond.com/rlsguard.html)
[![CI](https://github.com/Dexmond-Technologies/dexmond-gate-action/actions/workflows/ci.yml/badge.svg)](https://github.com/Dexmond-Technologies/dexmond-gate-action/actions/workflows/ci.yml)
[![npm @dexmond/sdk](https://img.shields.io/npm/v/@dexmond/sdk.svg)](https://www.npmjs.com/package/@dexmond/sdk)
[![npm @dexmond/mcp-server](https://img.shields.io/npm/v/@dexmond/mcp-server.svg)](https://www.npmjs.com/package/@dexmond/mcp-server)
[![PyPI dexmond-sdk](https://img.shields.io/pypi/v/dexmond-sdk.svg)](https://pypi.org/project/dexmond-sdk/)

Zero-dependency GitHub Action (**[live on GitHub Marketplace](https://github.com/marketplace/actions/dexmond-security-gate)**) that blocks leaked credentials (62 DLP detectors), 17-CWE static vulnerabilities, SQL injection sinks, `COPY ... PROGRAM` RCE, permissive `USING (true)` policies, missing PostgreSQL/Supabase `ENABLE/FORCE ROW LEVEL SECURITY`, and MCP `2025-06-18` tool-poisoning directly in Pull Requests — now with **O(N) ReDoS-free deterministic Supabase/PostgreSQL RLS Auto-Fix SQL patches (`v1.3.1`)**.

- **Supabase/PostgreSQL RLS Auto-Fix PR Patches (`v1.3.1`)** — catches 6 critical RLS/SQL flaws with exact line numbers using an O(N) ReDoS-hardened scanner (2,200-input fuzz suite verified) and emits copy-pasteable hardening SQL in PR comments, `GITHUB_STEP_SUMMARY`, SARIF `help.markdown`, and a consolidated `dexmond-rls-autofix.sql` artifact (`outputs.rls_patch_file`)
- **Inline PR Diff Annotations** (`::error` / `::warning`) on offending files
- **SARIF 2.1.0 Output** for native **GitHub Security -> Code Scanning**
- **Automatic PR Summary Comment** (single upserted comment when `github_token` is provided)
- **Zero-Key `demo_mode`** to try immediately on any PR

## Quick Start (Production + RLS Auto-Fix + Code Scanning SARIF)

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

      - name: Run Dexmond Security Gate
        id: dexmond
        uses: Dexmond-Technologies/dexmond-gate-action@v1
        with:
          api_key: ${{ secrets.DEXMOND_API_KEY }}
          scan_paths: "supabase/migrations,sql,src"
          enable_rls_autofix: "true"
          rls_patch_output: "dexmond-rls-autofix.sql"
          sarif_output: "dexmond-gate.sarif"
          github_token: ${{ secrets.GITHUB_TOKEN }}
          fail_on_findings: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: dexmond-gate.sarif
```

Get a free API key with **€5.00 Welcome Credits (5,000 credits)** at [dexmond.com/register.php](https://dexmond.com/register.php).

## Deterministic Supabase / PostgreSQL RLS Auto-Fix Rules (`v1.3.1`)

| Rule ID | Severity | What It Catches | Auto-Fix Generated |
|---|---|---|---|
| `DEXMOND_RLS_MISSING_ENABLE` | Critical | `CREATE TABLE` without `ENABLE ROW LEVEL SECURITY` | `ALTER TABLE ... ENABLE/FORCE ROW LEVEL SECURITY;` + `auth.uid()` policy |
| `DEXMOND_RLS_MISSING_FORCE` | High | RLS enabled without `FORCE ROW LEVEL SECURITY` | `ALTER TABLE ... FORCE ROW LEVEL SECURITY;` |
| `DEXMOND_RLS_PERMISSIVE_TRUE` | Critical | `USING (true)` or `WITH CHECK (true)` row-leak policies | `DROP POLICY` + tenant-scoped `auth.uid()` replacement |
| `DEXMOND_RLS_ANON_GRANT` | High | Blanket `GRANT ... TO anon` or `PUBLIC` | `REVOKE ALL ON TABLE ... FROM anon, PUBLIC;` |
| `DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH` | High | `SECURITY DEFINER` function without pinned `search_path` | `ALTER FUNCTION ... SET search_path = '';` |
| `DEXMOND_SQL_COPY_PROGRAM_RCE` | Critical | Server-side `COPY ... FROM/TO PROGRAM` shell execution | Flags removal + safe client `\copy` remediation |

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `api_key` | No* | `""` | Dexmond `dx_live_...` API key (*required unless `demo_mode: "true"`). |
| `scan_paths` | No | `.` | Comma-separated files or directories to scan. |
| `enable_rls_autofix` | No | `true` | Generate line-accurate Supabase/PostgreSQL RLS auto-fix SQL patches in PR comments, Job Summary & SARIF. |
| `rls_patch_output` | No | `dexmond-rls-autofix.sql` | Output path for consolidated auto-fix SQL migration patch (written when RLS findings exist). |
| `enable_cwe_review` | No | `true` | Run 17-CWE static code security review on JS/TS/Python/PHP files. |
| `enable_mcp_audit` | No | `true` | Run MCP `2025-06-18` tool-poisoning & annotation security audit on JSON tool manifests. |
| `enable_firewall_audit` | No | `false` | Run Sentinel 2.0 firewall policy audit on JSON firewall rule files. |
| `fail_on_findings` | No | `true` | Exit non-zero if secrets, CWE vulnerabilities, or critical SQL/RLS/MCP flaws are detected. |
| `sarif_output` | No | `dexmond-gate.sarif` | Output path for SARIF 2.1.0 file. |
| `github_token` | No | `""` | Pass `${{ secrets.GITHUB_TOKEN }}` to upsert a PR summary comment with RLS auto-fix SQL patches. |
| `demo_mode` | No | `false` | Set `"true"` to preview via public `/api/demo.php` with no API key. |

## Outputs

| Output | Description |
|---|---|
| `total_findings` | Total security, CWE, SQL/RLS, firewall, MCP & DLP findings detected. |
| `sarif_file` | Path to generated SARIF 2.1.0 file. |
| `rls_patch_file` | Path to generated consolidated `dexmond-rls-autofix.sql` patch (empty when clean). |

## Links
- [Dexmond RLSGuard + CodeGate](https://dexmond.com/rlsguard.html)
- [Dexmond Integrations & 1-Click Cursor MCP](https://dexmond.com/integrations.html)
- [Dexmond SDKs, MCP Server, VS Code Extension & `dexmond-mcp-audit` (`dexmond-sdk`)](https://github.com/Dexmond-Technologies/dexmond-sdk)
- [Runnable Recipes (`dexmond-cookbook`)](https://github.com/Dexmond-Technologies/dexmond-cookbook)
