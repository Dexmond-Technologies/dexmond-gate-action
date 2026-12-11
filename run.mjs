#!/usr/bin/env node
/**
 * Dexmond Security Gate GitHub Action Runner v1.3.0 (Zero Runtime Dependencies)
 * - Scans source/config/SQL/policy/MCP files using:
 *     1. Dexmond Shield DLP v2 (62 secret/PII detectors)
 *     2. Agent SQL-Alpha v2 + Deterministic RLSGuard Auto-Fix Patch Engine (Supabase/PostgreSQL RLS)
 *     3. Zero-Trust 17-CWE Code Security Review (ai.security_review static mode)
 *     4. Optional Sentinel 2.0 Firewall Policy Audit (sentinel.policy_compile)
 *     5. MCP 2025-06-18 Tool-Poisoning & Annotation Auditor (shield.mcp_audit)
 * - Emits native GitHub Actions inline diff annotations (::error / ::warning) with line numbers
 * - Writes SARIF 2.1.0 for GitHub Security -> Code Scanning (with SQL remediation markdown)
 * - Upserts PR summary comment with copy-pasteable RLS Auto-Fix SQL patches & writes GITHUB_STEP_SUMMARY
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { analyzeSqlRlsAutofix, buildRlsPatchMarkdown, buildConsolidatedSqlPatch } from './rls_autofix.mjs';

const API_KEY = process.env.DEXMOND_API_KEY || '';
const API_BASE = (process.env.DEXMOND_API_BASE || 'https://dexmond.com').replace(/\/+$/, '');
const SCAN_PATHS = (process.env.DEXMOND_SCAN_PATHS || '.').split(',').map((s) => s.trim()).filter(Boolean);
const ENABLE_CWE_REVIEW = (process.env.DEXMOND_ENABLE_CWE_REVIEW || 'true') !== 'false';
const ENABLE_FIREWALL_AUDIT = (process.env.DEXMOND_ENABLE_FIREWALL_AUDIT || 'false') === 'true';
const ENABLE_MCP_AUDIT = (process.env.DEXMOND_ENABLE_MCP_AUDIT || 'true') !== 'false';
const ENABLE_RLS_AUTOFIX = (process.env.DEXMOND_ENABLE_RLS_AUTOFIX || 'true') !== 'false';
const FAIL_ON_FINDINGS = (process.env.DEXMOND_FAIL_ON_FINDINGS || 'true') !== 'false';
const SARIF_OUTPUT = (process.env.DEXMOND_SARIF_OUTPUT || 'dexmond-gate.sarif').trim();
const RLS_PATCH_OUTPUT = (process.env.DEXMOND_RLS_PATCH_OUTPUT || 'dexmond-rls-autofix.sql').trim();
const GITHUB_TOKEN = process.env.DEXMOND_GITHUB_TOKEN || '';
const DEMO_MODE = (process.env.DEXMOND_DEMO_MODE || 'false') === 'true';

if (!API_KEY && !DEMO_MODE) {
  console.error('DEXMOND_API_KEY is required (or set demo_mode: "true" for a public preview scan).');
  process.exit(1);
}

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'vendor', '.venv']);
const ALLOWED_EXT = new Set(['.js', '.mjs', '.ts', '.tsx', '.py', '.php', '.sql', '.json', '.yml', '.yaml', '.env', '.sh']);
const CODE_EXT = new Set(['.js', '.mjs', '.ts', '.tsx', '.py', '.php']);

function collectFiles(target, out = []) {
  if (!fs.existsSync(target) || out.length >= 40) return out;
  const st = fs.statSync(target);
  if (st.isFile()) {
    if (st.size <= 32768 && ALLOWED_EXT.has(path.extname(target).toLowerCase())) out.push(target);
    return out;
  }
  for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
    if (out.length >= 40) break;
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(target, entry.name);
    if (entry.isDirectory()) collectFiles(full, out);
    else if (entry.isFile()) collectFiles(full, out);
  }
  return out;
}

async function dexCall(service, operation, input) {
  if (DEMO_MODE) {
    const res = await fetch(`${API_BASE}/api/demo.php`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ demo: `${service}.${operation}`, input }),
    });
    const json = await res.json();
    if (!res.ok || !json.ok) throw new Error(json.error || `Demo HTTP ${res.status}`);
    return json;
  }
  const res = await fetch(`${API_BASE}/api/v1/commerce.php`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': API_KEY,
      'Idempotency-Key': 'gha-' + crypto.randomBytes(10).toString('hex'),
    },
    body: JSON.stringify({ service, operation, input }),
  });
  const json = await res.json();
  if (!res.ok || !json.ok) throw new Error(json.error || `HTTP ${res.status}`);
  return json;
}

function escapeAnnotation(msg) {
  return String(msg || '').replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function emitAnnotation(finding) {
  const level = finding.severity === 'critical' || finding.severity === 'high' ? 'error' : 'warning';
  const file = finding.file.replace(/\\/g, '/').replace(/^\.\//, '');
  const line = finding.line || 1;
  console.log(`::${level} file=${file},line=${line},title=${escapeAnnotation(finding.ruleId)}::${escapeAnnotation(finding.message)}`);
}

function buildSarif(findings) {
  const rulesMap = new Map();
  const results = [];
  for (const f of findings) {
    if (!rulesMap.has(f.ruleId)) {
      const tags = ['security', 'dexmond', f.engine];
      if (f.cwe) tags.push(`external/cwe/${String(f.cwe).toLowerCase()}`);
      const helpObj = f.remediation
        ? {
            text: f.remediation,
            ...(f.sqlFix ? { markdown: `${f.remediation}\n\n\`\`\`sql\n${f.sqlFix}\n\`\`\`` } : {}),
          }
        : undefined;
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.cwe ? `${f.ruleId} (${f.cwe})` : f.ruleId },
        help: helpObj,
        defaultConfiguration: { level: f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning' },
        properties: { tags },
      });
    }
    results.push({
      ruleId: f.ruleId,
      level: f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning',
      message: { text: f.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.file.replace(/\\/g, '/').replace(/^\.\//, '') },
            region: { startLine: f.line || 1 },
          },
        },
      ],
    });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Dexmond Security Gate',
            version: '1.3.0',
            informationUri: 'https://dexmond.com/integrations.html',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

function buildReportMarkdown(summary, findings, rlsPatches) {
  const rows = findings.slice(0, 25).map((f) => `| \`${f.severity.toUpperCase()}\` | \`${f.file}:${f.line || 1}\` | \`${f.ruleId}\` | ${String(f.message).replace(/\|/g, '\\|')} |`).join('\n');
  const patchSection = buildRlsPatchMarkdown(rlsPatches);
  return [
    '<!-- dexmond-gate-report -->',
    `### ${summary.total_findings === 0 ? '✅ Dexmond Security Gate v1.3: PASS' : `🚨 Dexmond Security Gate v1.3: ${summary.total_findings} Finding(s)`}`,
    `Scanned **${summary.files_scanned}** file(s) using Shield DLP v2 + SQL-Alpha/RLSGuard${ENABLE_CWE_REVIEW ? ' + 17-CWE Code Review' : ''}${ENABLE_MCP_AUDIT ? ' + MCP Audit' : ''}${ENABLE_FIREWALL_AUDIT ? ' + Sentinel Firewall Audit' : ''} (\`${DEMO_MODE ? 'demo_mode' : 'live_api'}\`).`,
    '',
    findings.length > 0
      ? `| Severity | Location | Rule | Details |\n|---|---|---|---|\n${rows}`
      : 'No leaked secrets, CWE code vulnerabilities, SQL injection sinks, or missing PostgreSQL/Supabase RLS policies detected.',
    ...(patchSection ? ['', patchSection] : []),
    '',
    '<sub>Powered by [Dexmond Technologies](https://dexmond.com/integrations.html) · [Marketplace Action](https://github.com/marketplace/actions/dexmond-security-gate)</sub>',
  ].join('\n');
}

async function upsertPrComment(summary, findings, rlsPatches) {
  const body = buildReportMarkdown(summary, findings, rlsPatches);

  if (process.env.GITHUB_STEP_SUMMARY) {
    try {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${body}\n`);
    } catch (_) {}
  }

  if (!GITHUB_TOKEN || !process.env.GITHUB_REPOSITORY || !process.env.GITHUB_EVENT_PATH) return;
  let event = {};
  try { event = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8')); } catch (_) { return; }
  const prNumber = event.pull_request?.number;
  if (!prNumber) return;

  const marker = '<!-- dexmond-gate-report -->';
  const base = `https://api.github.com/repos/${process.env.GITHUB_REPOSITORY}/issues/${prNumber}/comments`;
  const headers = {
    Authorization: `Bearer ${GITHUB_TOKEN}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'User-Agent': 'dexmond-gate-action/1.3',
  };
  try {
    const listRes = await fetch(`${base}?per_page=50`, { headers });
    const comments = listRes.ok ? await listRes.json() : [];
    const existing = Array.isArray(comments) ? comments.find((c) => typeof c.body === 'string' && c.body.includes(marker)) : null;
    if (existing) {
      await fetch(`https://api.github.com/repos/${process.env.GITHUB_REPOSITORY}/issues/comments/${existing.id}`, {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ body }),
      });
    } else {
      await fetch(base, { method: 'POST', headers, body: JSON.stringify({ body }) });
    }
  } catch (err) {
    console.warn('Warning: could not post PR comment:', err.message);
  }
}

async function main() {
  const files = [];
  for (const p of SCAN_PATHS) collectFiles(p, files);

  const normalizedFindings = [];
  const rlsPatches = [];
  let dlpHighRiskItems = 0;
  let sqlFailures = 0;
  let cweFindings = 0;
  let firewallWarnings = 0;
  let mcpFindings = 0;

  if (files.length > 0) {
    // 1. Shield DLP v2
    if (DEMO_MODE) {
      for (const f of files.slice(0, 6)) {
        const res = await dexCall('shield', 'dlp_scan', { text: fs.readFileSync(f, 'utf8').slice(0, 8000), include_pii: false });
        const list = res.data?.findings || [];
        if (list.length > 0) dlpHighRiskItems++;
        for (const item of list) {
          normalizedFindings.push({
            engine: 'shield.dlp_scan',
            file: f,
            line: 1,
            ruleId: `DEXMOND_DLP_${item.type || 'SECRET'}`,
            severity: item.severity || 'high',
            cwe: 'CWE-798',
            remediation: 'Rotate credential immediately and inject via environment secrets.',
            message: `Secret detected (${item.type || 'credential'}). Rotate immediately and move to secrets manager.`,
          });
        }
      }
    } else {
      const dlpItems = files.slice(0, 50).map((f) => ({ id: f, text: fs.readFileSync(f, 'utf8').slice(0, 8000) }));
      const dlpRes = await dexCall('shield', 'dlp_batch', { items: dlpItems, include_pii: false });
      dlpHighRiskItems = Number(dlpRes.data?.high_risk_items || 0);
      for (const itemRes of dlpRes.data?.results || []) {
        const file = itemRes.id || 'unknown';
        for (const f of itemRes.findings || []) {
          normalizedFindings.push({
            engine: 'shield.dlp_batch',
            file,
            line: 1,
            ruleId: `DEXMOND_DLP_${f.type || 'SECRET'}`,
            severity: f.severity || 'high',
            cwe: 'CWE-798',
            remediation: 'Rotate credential immediately and inject via environment secrets.',
            message: `Secret detected (${f.type || 'credential'}). Rotate immediately and move to secrets manager.`,
          });
        }
      }
    }

    // 2. SQL-Alpha v2 + Deterministic Supabase/PostgreSQL RLS Auto-Fix Patch Engine
    const sqlFiles = files.filter((x) => x.toLowerCase().endsWith('.sql')).slice(0, 15);
    for (const f of sqlFiles) {
      const sqlContent = fs.readFileSync(f, 'utf8').slice(0, 16000);
      let fileHasRlsAutofix = false;
      if (ENABLE_RLS_AUTOFIX) {
        const localRls = analyzeSqlRlsAutofix(sqlContent, f);
        if (localRls.findings.length > 0) {
          fileHasRlsAutofix = true;
          sqlFailures++;
          normalizedFindings.push(...localRls.findings);
          rlsPatches.push(...localRls.patches);
        }
      }
      const aud = await dexCall('sqlalpha', 'audit', { sql: sqlContent });
      if (aud.data?.safe_for_execution === false) {
        if (!fileHasRlsAutofix) sqlFailures++;
        for (const sf of aud.data?.findings || []) {
          const codeUpper = String(sf.code || 'VIOLATION').toUpperCase();
          // Skip duplicate generic RLS warnings if deterministic line-level RLSGuard patch already emitted
          if (fileHasRlsAutofix && /RLS|ROW_LEVEL_SECURITY|PERMISSIVE|COPY_PROGRAM/.test(codeUpper)) continue;
          normalizedFindings.push({
            engine: 'sqlalpha.audit',
            file: f,
            line: 1,
            ruleId: `DEXMOND_SQL_${codeUpper}`,
            severity: sf.severity || 'high',
            cwe: 'CWE-89',
            remediation: sf.remediation || 'Harden SQL statement and enable/force PostgreSQL RLS.',
            message: `${sf.message || sf.code} — ${sf.remediation || 'Harden SQL statement and enable/force RLS.'}`,
          });
        }
      }
    }

    // 3. 17-CWE Static Code Security Review (ai.security_review, deterministic static mode)
    if (ENABLE_CWE_REVIEW) {
      const codeFiles = files.filter((x) => CODE_EXT.has(path.extname(x).toLowerCase())).slice(0, DEMO_MODE ? 3 : 10);
      for (const f of codeFiles) {
        const rev = await dexCall('ai', 'security_review', {
          code: fs.readFileSync(f, 'utf8').slice(0, 3500),
          language: path.extname(f).replace('.', ''),
          deep_ai_analysis: false,
        });
        const list = rev.data?.findings || rev.data?.static_findings || [];
        for (const cf of list) {
          cweFindings++;
          normalizedFindings.push({
            engine: 'ai.security_review',
            file: f,
            line: Number(cf.line || 1),
            ruleId: `DEXMOND_CWE_${String(cf.rule_id || cf.cwe || 'FINDING').replace(/[^A-Za-z0-9_-]/g, '_').toUpperCase()}`,
            severity: cf.severity || 'high',
            cwe: cf.cwe || null,
            remediation: cf.remediation || cf.fix || 'Remediate CWE finding before merge.',
            message: `${cf.cwe ? `[${cf.cwe}] ` : ''}${cf.title || cf.message || cf.rule_id}${cf.remediation ? ` — ${cf.remediation}` : ''}`,
          });
        }
      }
    }

    // 4. Optional Sentinel 2.0 Firewall Policy Audit
    if (ENABLE_FIREWALL_AUDIT) {
      const jsonFiles = files.filter((x) => x.toLowerCase().endsWith('.json')).slice(0, 5);
      for (const f of jsonFiles) {
        let parsed = null;
        try { parsed = JSON.parse(fs.readFileSync(f, 'utf8')); } catch (_) { continue; }
        if (!parsed || !Array.isArray(parsed.rules)) continue;
        const compiled = await dexCall('sentinel', 'policy_compile', parsed);
        for (const w of compiled.data?.warnings || []) {
          firewallWarnings++;
          normalizedFindings.push({
            engine: 'sentinel.policy_compile',
            file: f,
            line: 1,
            ruleId: 'DEXMOND_SENTINEL_EXPOSURE',
            severity: 'high',
            cwe: 'CWE-284',
            remediation: 'Restrict source_cidr or enforce default_inbound: "deny".',
            message: typeof w === 'string' ? w : (w.message || JSON.stringify(w)),
          });
        }
      }
    }

    // 5. MCP 2025-06-18 Tool-Poisoning, Credential-Arg Leak & Annotation Audit (shield.mcp_audit)
    if (ENABLE_MCP_AUDIT) {
      const jsonFiles = files.filter((x) => x.toLowerCase().endsWith('.json')).slice(0, 10);
      for (const f of jsonFiles) {
        let parsed = null;
        try { parsed = JSON.parse(fs.readFileSync(f, 'utf8')); } catch (_) { continue; }
        const toolsArr = Array.isArray(parsed?.tools)
          ? parsed.tools
          : (Array.isArray(parsed?.result?.tools) ? parsed.result.tools : null);
        if (!toolsArr || toolsArr.length === 0 || typeof toolsArr[0]?.name !== 'string') continue;
        const mcpRes = await dexCall('shield', 'mcp_audit', { tools: toolsArr });
        for (const mf of mcpRes.data?.findings || []) {
          mcpFindings++;
          normalizedFindings.push({
            engine: 'shield.mcp_audit',
            file: f,
            line: 1,
            ruleId: mf.rule_id || 'MCP-AUDIT-FINDING',
            severity: mf.severity || 'high',
            cwe: mf.cwe || 'CWE-74',
            remediation: mf.remediation || 'Harden MCP tool schema and add explicit MCP 2025-06-18 annotations.',
            message: `[${mf.tool || 'mcp'}] ${mf.message || mf.rule_id}`,
          });
        }
      }
    }
  }

  for (const f of normalizedFindings) emitAnnotation(f);

  if (SARIF_OUTPUT) {
    fs.writeFileSync(SARIF_OUTPUT, JSON.stringify(buildSarif(normalizedFindings), null, 2));
  }

  let wroteRlsPatchFile = '';
  if (RLS_PATCH_OUTPUT && rlsPatches.length > 0) {
    fs.writeFileSync(RLS_PATCH_OUTPUT, buildConsolidatedSqlPatch(rlsPatches));
    wroteRlsPatchFile = RLS_PATCH_OUTPUT;
  }

  const totalFindings = normalizedFindings.length;
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(
      process.env.GITHUB_OUTPUT,
      `total_findings=${totalFindings}\nsarif_file=${SARIF_OUTPUT}\nrls_patch_file=${wroteRlsPatchFile}\n`
    );
  }

  const summary = {
    ok: totalFindings === 0,
    action_version: '1.3.0',
    files_scanned: files.length,
    total_findings: totalFindings,
    dlp_high_risk_items: dlpHighRiskItems,
    sql_audit_failures: sqlFailures,
    rls_autofix_patches: rlsPatches.length,
    cwe_findings: cweFindings,
    firewall_warnings: firewallWarnings,
    mcp_findings: mcpFindings,
    sarif_file: SARIF_OUTPUT || null,
    rls_patch_file: wroteRlsPatchFile || null,
  };
  await upsertPrComment(summary, normalizedFindings, rlsPatches);
  console.log(JSON.stringify(summary, null, 2));

  if (FAIL_ON_FINDINGS && totalFindings > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Dexmond Security Gate error:', err.message);
  process.exit(1);
});
