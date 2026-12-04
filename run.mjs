#!/usr/bin/env node
/**
 * Dexmond Security Gate GitHub Action Runner v1.0 (Zero Runtime Dependencies)
 * - Scans source/config/SQL files using Dexmond Shield DLP v2 + SQL-Alpha v2
 * - Emits native GitHub Actions inline diff annotations (::error / ::warning)
 * - Writes SARIF 2.1.0 for GitHub Security -> Code Scanning
 * - Optionally upserts a clean PR summary comment when github_token is passed
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const API_KEY = process.env.DEXMOND_API_KEY || '';
const API_BASE = (process.env.DEXMOND_API_BASE || 'https://dexmond.com').replace(/\/+$/, '');
const SCAN_PATHS = (process.env.DEXMOND_SCAN_PATHS || '.').split(',').map((s) => s.trim()).filter(Boolean);
const FAIL_ON_FINDINGS = (process.env.DEXMOND_FAIL_ON_FINDINGS || 'true') !== 'false';
const SARIF_OUTPUT = (process.env.DEXMOND_SARIF_OUTPUT || 'dexmond-gate.sarif').trim();
const GITHUB_TOKEN = process.env.DEXMOND_GITHUB_TOKEN || '';
const DEMO_MODE = (process.env.DEXMOND_DEMO_MODE || 'false') === 'true';

if (!API_KEY && !DEMO_MODE) {
  console.error('DEXMOND_API_KEY is required (or set demo_mode: "true" for a public preview scan).');
  process.exit(1);
}

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'vendor', '.venv']);
const ALLOWED_EXT = new Set(['.js', '.mjs', '.ts', '.tsx', '.py', '.php', '.sql', '.json', '.yml', '.yaml', '.env', '.sh']);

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
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.ruleId },
        defaultConfiguration: { level: f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning' },
        properties: { tags: ['security', 'dexmond', f.engine] },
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
            version: '1.0.0',
            informationUri: 'https://dexmond.com/integrations.html',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

async function upsertPrComment(summary, findings) {
  if (!GITHUB_TOKEN || !process.env.GITHUB_REPOSITORY || !process.env.GITHUB_EVENT_PATH) return;
  let event = {};
  try { event = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8')); } catch (_) { return; }
  const prNumber = event.pull_request?.number;
  if (!prNumber) return;

  const marker = '<!-- dexmond-gate-report -->';
  const rows = findings.slice(0, 20).map((f) => `| \`${f.severity.toUpperCase()}\` | \`${f.file}\` | \`${f.ruleId}\` | ${String(f.message).replace(/\|/g, '\\|')} |`).join('\n');
  const body = [
    marker,
    `### ${summary.total_findings === 0 ? '✅ Dexmond Security Gate: PASS' : `🚨 Dexmond Security Gate: ${summary.total_findings} Finding(s)`}`,
    `Scanned **${summary.files_scanned}** file(s) using Dexmond Shield DLP v2 + SQL-Alpha v2 (\`${DEMO_MODE ? 'demo_mode' : 'live_api'}\`).`,
    '',
    findings.length > 0
      ? `| Severity | File | Rule | Details |\n|---|---|---|---|\n${rows}`
      : 'No leaked secrets, SQL injection sinks, or missing PostgreSQL RLS policies detected.',
    '',
    '<sub>Powered by [Dexmond Technologies](https://dexmond.com/integrations.html) · [Marketplace Action](https://github.com/Dexmond-Technologies/dexmond-gate-action)</sub>',
  ].join('\n');

  const base = `https://api.github.com/repos/${process.env.GITHUB_REPOSITORY}/issues/${prNumber}/comments`;
  const headers = {
    Authorization: `Bearer ${GITHUB_TOKEN}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'User-Agent': 'dexmond-gate-action/1.0',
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
  let dlpHighRiskItems = 0;
  let sqlFailures = 0;

  if (files.length > 0) {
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
            message: `Secret detected (${f.type || 'credential'}). Rotate immediately and move to secrets manager.`,
          });
        }
      }
    }

    for (const f of files.filter((x) => x.toLowerCase().endsWith('.sql')).slice(0, 5)) {
      const aud = await dexCall('sqlalpha', 'audit', { sql: fs.readFileSync(f, 'utf8').slice(0, 16000) });
      if (aud.data?.safe_for_execution === false) {
        sqlFailures++;
        for (const sf of aud.data?.findings || []) {
          normalizedFindings.push({
            engine: 'sqlalpha.audit',
            file: f,
            line: 1,
            ruleId: `DEXMOND_SQL_${String(sf.code || 'VIOLATION').toUpperCase()}`,
            severity: sf.severity || 'high',
            message: `${sf.message || sf.code} — ${sf.remediation || 'Harden SQL statement and enable/force RLS.'}`,
          });
        }
      }
    }
  }

  for (const f of normalizedFindings) emitAnnotation(f);

  if (SARIF_OUTPUT) {
    fs.writeFileSync(SARIF_OUTPUT, JSON.stringify(buildSarif(normalizedFindings), null, 2));
  }

  const totalFindings = normalizedFindings.length;
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `total_findings=${totalFindings}\nsarif_file=${SARIF_OUTPUT}\n`);
  }

  const summary = {
    ok: totalFindings === 0,
    files_scanned: files.length,
    total_findings: totalFindings,
    dlp_high_risk_items: dlpHighRiskItems,
    sql_audit_failures: sqlFailures,
    sarif_file: SARIF_OUTPUT || null,
  };
  await upsertPrComment(summary, normalizedFindings);
  console.log(JSON.stringify(summary, null, 2));

  if (FAIL_ON_FINDINGS && totalFindings > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error('Dexmond Security Gate error:', err.message);
  process.exit(1);
});
