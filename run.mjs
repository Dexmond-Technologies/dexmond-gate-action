#!/usr/bin/env node
/**
 * Dexmond Security Gate GitHub Action Runner v1.3.2 (Zero Runtime Dependencies)
 * - Scans source/config/SQL/policy/MCP files using:
 *     1. Dexmond Shield DLP v2 (62 secret/PII detectors)
 *     2. Agent SQL-Alpha v2 + Deterministic RLSGuard Auto-Fix Patch Engine (Supabase/PostgreSQL RLS)
 *     3. Zero-Trust 17-CWE Code Security Review (ai.security_review static mode)
 *     4. Optional Sentinel 2.0 Firewall Policy Audit (sentinel.policy_compile)
 *     5. MCP 2025-06-18 Tool-Poisoning & Annotation Auditor (shield.mcp_audit)
 * - Security invariants:
 *     - Strict HTTPS validation on api_base (blocks plaintext HTTP & SSRF key exfiltration; allows 127.0.0.1 in tests).
 *     - Strict workspace path confinement + symlink refusal on scan_paths, sarif_output & rls_patch_output.
 *     - Newline/property escaping on GitHub Actions annotations, GITHUB_OUTPUT, and PR Markdown tables.
 *     - Strict owner/repo validation on GitHub API PR comment upsert.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { analyzeSqlRlsAutofix, buildRlsPatchMarkdown, buildConsolidatedSqlPatch } from './rls_autofix.mjs';

export const ACTION_VERSION = '1.3.2';
const SAFE_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'vendor', '.venv']);
const ALLOWED_EXT = new Set(['.js', '.mjs', '.ts', '.tsx', '.py', '.php', '.sql', '.json', '.yml', '.yaml', '.env', '.sh']);
const CODE_EXT = new Set(['.js', '.mjs', '.ts', '.tsx', '.py', '.php']);

export function validateApiBase(rawBase) {
  const cleaned = String(rawBase || 'https://dexmond.com').trim().replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error(`Invalid api_base URL: ${cleaned}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('api_base must not contain embedded credentials.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('api_base must not contain query string or fragment.');
  }
  const isLocalTest = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocalTest)) {
    throw new Error(`Refusing insecure non-HTTPS api_base: ${cleaned}`);
  }
  return cleaned;
}

export function sanitizeHeaderSecret(rawVal, name) {
  const val = String(rawVal || '').trim();
  if (/[\r\n\0]/.test(val)) {
    throw new Error(`Control characters rejected in ${name}`);
  }
  return val;
}

export function scrubSecrets(text, secrets = []) {
  let out = String(text == null ? '' : text);
  for (const s of secrets) {
    if (typeof s === 'string' && s.length >= 6) {
      out = out.split(s).join('[REDACTED]');
    }
  }
  return out
    .replace(/\b(?:dxk?_(?:live|test)_[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,})\b/g, '[REDACTED]');
}

export function resolveConfinedPath(workspaceRoot, rawPath, { mustExist = false, allowDirectory = false } = {}) {
  const rootReal = fs.realpathSync(workspaceRoot);
  const cleaned = String(rawPath || '').trim();
  if (!cleaned) throw new Error('Path must be non-empty');
  if (cleaned.includes('\0') || /[\r\n]/.test(cleaned)) {
    throw new Error('Control characters rejected in path');
  }
  if (path.isAbsolute(cleaned)) {
    throw new Error(`Absolute paths are not permitted outside workspace confinement: ${cleaned}`);
  }
  const candidate = path.resolve(rootReal, cleaned);
  const rel = path.relative(rootReal, candidate);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Path traversal outside workspace refused: ${cleaned}`);
  }
  const segments = rel ? rel.split(path.sep) : [];
  let cursor = rootReal;
  for (const seg of segments) {
    cursor = path.join(cursor, seg);
    if (fs.existsSync(cursor)) {
      if (fs.lstatSync(cursor).isSymbolicLink()) {
        throw new Error(`Symlink rejected for security: ${cleaned}`);
      }
    } else {
      break;
    }
  }
  if (mustExist) {
    if (!fs.existsSync(candidate)) {
      throw new Error(`Required path does not exist: ${cleaned}`);
    }
    const st = fs.lstatSync(candidate);
    if (!allowDirectory && st.isDirectory()) {
      throw new Error(`Expected file but found directory: ${cleaned}`);
    }
  }
  return candidate;
}

export function collectFiles(target, out = [], workspaceRoot = process.cwd(), stats = null) {
  const recordSkip = (relPath, reason, extra = {}) => {
    if (stats && Array.isArray(stats.skipped) && stats.skipped.length < 100) {
      stats.skipped.push({ path: String(relPath || target), reason, ...extra });
    }
  };
  const rootReal = fs.realpathSync(workspaceRoot);
  if (out.length >= 40) {
    recordSkip(target, 'file_limit_exceeded');
    return out;
  }
  let resolved;
  try {
    resolved = path.isAbsolute(target)
      ? (() => {
          const rel = path.relative(rootReal, target);
          if (rel.startsWith('..') || path.isAbsolute(rel)) throw new Error('outside');
          return resolveConfinedPath(rootReal, rel || '.', { mustExist: true, allowDirectory: true });
        })()
      : resolveConfinedPath(rootReal, target, { mustExist: true, allowDirectory: true });
  } catch (err) {
    if (err && /Symlink rejected/i.test(err.message)) {
      recordSkip(target, 'symlink_refused');
    }
    return out;
  }
  const st = fs.lstatSync(resolved);
  if (st.isSymbolicLink()) {
    recordSkip(path.relative(rootReal, resolved).replace(/\\/g, '/'), 'symlink_refused');
    return out;
  }
  if (st.isFile()) {
    const ext = path.extname(resolved).toLowerCase();
    const relOut = path.relative(rootReal, resolved).replace(/\\/g, '/');
    if (ALLOWED_EXT.has(ext)) {
      if (st.size > 32768) {
        recordSkip(relOut, 'exceeds_max_bytes', { bytes: st.size, limit: 32768 });
      } else if (!out.includes(relOut)) {
        out.push(relOut);
      }
    }
    return out;
  }
  if (!st.isDirectory()) return out;
  for (const entry of fs.readdirSync(resolved, { withFileTypes: true })) {
    const full = path.join(resolved, entry.name);
    const relEntry = path.relative(rootReal, full).replace(/\\/g, '/');
    if (SKIP_DIRS.has(entry.name)) continue;
    if (entry.isSymbolicLink()) {
      recordSkip(relEntry, 'symlink_refused');
      continue;
    }
    if (out.length >= 40) {
      if (entry.isFile() && ALLOWED_EXT.has(path.extname(entry.name).toLowerCase())) {
        recordSkip(relEntry, 'file_limit_exceeded');
      }
      continue;
    }
    if (entry.isDirectory()) collectFiles(full, out, rootReal, stats);
    else if (entry.isFile()) collectFiles(full, out, rootReal, stats);
  }
  return out;
}

export function escapeAnnotation(msg) {
  return String(msg || '').replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

export function escapeAnnotationProperty(val) {
  return escapeAnnotation(val).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function escapeMarkdownCell(val, maxLen = 280) {
  const s = String(val == null ? '' : val)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/([\\`|<>[\]()!])/g, '\\$1')
    .trim();
  return s.length > maxLen ? `${s.slice(0, maxLen - 1)}…` : s;
}

export function formatGithubOutputs(outputs) {
  return Object.entries(outputs)
    .map(([k, v]) => `${k}=${String(v == null ? '' : v).replace(/[\r\n]/g, '')}`)
    .join('\n') + '\n';
}

export function formatAnnotationLine(finding) {
  const level = finding.severity === 'critical' || finding.severity === 'high' ? 'error' : 'warning';
  const file = escapeAnnotationProperty(String(finding.file || '').replace(/\\/g, '/').replace(/^\.\//, ''));
  const line = Number.isInteger(Number(finding.line)) && Number(finding.line) > 0 ? Number(finding.line) : 1;
  return `::${level} file=${file},line=${line},title=${escapeAnnotationProperty(finding.ruleId)}::${escapeAnnotation(finding.message)}`;
}

function emitAnnotation(finding) {
  console.log(formatAnnotationLine(finding));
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
            version: ACTION_VERSION,
            informationUri: 'https://dexmond.com/integrations.html',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

export function buildReportMarkdown(summary, findings, rlsPatches, opts) {
  const rows = findings.slice(0, 25).map((f) => {
    const sev = escapeMarkdownCell(String(f.severity || 'high').toUpperCase(), 16);
    const loc = escapeMarkdownCell(`${f.file}:${f.line || 1}`, 120);
    const rule = escapeMarkdownCell(f.ruleId, 64);
    const msg = escapeMarkdownCell(f.message, 240);
    return `| \`${sev}\` | \`${loc}\` | \`${rule}\` | ${msg} |`;
  }).join('\n');
  const patchSection = buildRlsPatchMarkdown(rlsPatches);
  const skippedCount = Array.isArray(summary.skipped_files) ? summary.skipped_files.length : 0;
  const truncatedCount = Array.isArray(summary.truncated_files) ? summary.truncated_files.length : 0;
  const coverageNotice = (skippedCount > 0 || truncatedCount > 0)
    ? `> ⚠️ **Partial scan coverage:** ${skippedCount} file(s) skipped (size/symlink/count cap) and ${truncatedCount} remote scan payload(s) truncated. Review job JSON output for exact paths.`
    : '';
  return [
    '<!-- dexmond-gate-report -->',
    `### ${summary.total_findings === 0 ? `✅ Dexmond Security Gate v${ACTION_VERSION}: PASS` : `🚨 Dexmond Security Gate v${ACTION_VERSION}: ${summary.total_findings} Finding(s)`}`,
    `Scanned **${summary.files_scanned}** file(s) using Shield DLP v2 + SQL-Alpha/RLSGuard${opts.enableCweReview ? ' + 17-CWE Code Review' : ''}${opts.enableMcpAudit ? ' + MCP Audit' : ''}${opts.enableFirewallAudit ? ' + Sentinel Firewall Audit' : ''} (\`${opts.demoMode ? 'demo_mode' : 'live_api'}\`).`,
    ...(coverageNotice ? ['', coverageNotice] : []),
    '',
    findings.length > 0
      ? `| Severity | Location | Rule | Details |\n|---|---|---|---|\n${rows}`
      : 'No leaked secrets, CWE code vulnerabilities, SQL injection sinks, or missing PostgreSQL/Supabase RLS policies detected.',
    ...(patchSection ? ['', patchSection] : []),
    ...(opts.demoMode || skippedCount > 0 || truncatedCount > 0
      ? ['', '> 💡 **Unlock unlimited private-repo files, org-wide PR gates & FIPS 204 ML-DSA-65 compliance receipts** on [Dexmond Team (€499/mo)](https://dexmond.com/enterprise-pilot.html?src=gate-action) · [2026 RLS & MCP Security Report](https://dexmond.com/research/state-of-rls-and-mcp-2026.html).']
      : []),
    '',
    '<sub>Powered by [Dexmond Technologies](https://dexmond.com/integrations.html) · [Marketplace Action](https://github.com/marketplace/actions/dexmond-security-gate)</sub>',
  ].join('\n');
}

export async function upsertPrComment(summary, findings, rlsPatches, opts) {
  const body = buildReportMarkdown(summary, findings, rlsPatches, opts);

  if (process.env.GITHUB_STEP_SUMMARY) {
    try {
      fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${body}\n`);
    } catch (_) {}
  }

  const repo = process.env.GITHUB_REPOSITORY || '';
  if (!opts.githubToken || !repo || !process.env.GITHUB_EVENT_PATH) return;
  if (!SAFE_REPO_RE.test(repo)) {
    throw new Error(`Invalid GITHUB_REPOSITORY format: ${repo}`);
  }
  let event = {};
  try { event = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8')); } catch (_) { return; }
  const prNumber = Number(event.pull_request?.number);
  if (!Number.isInteger(prNumber) || prNumber <= 0) return;

  const marker = '<!-- dexmond-gate-report -->';
  const base = `https://api.github.com/repos/${repo}/issues/${prNumber}/comments`;
  const headers = {
    Authorization: `Bearer ${opts.githubToken}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'User-Agent': `dexmond-gate-action/${ACTION_VERSION}`,
  };
  try {
    const fetchOpts = {
      headers,
      redirect: 'error',
      signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(15_000) : undefined,
    };
    const listRes = await fetch(`${base}?per_page=50`, fetchOpts);
    const comments = listRes.ok ? await listRes.json() : [];
    const existing = Array.isArray(comments)
      ? comments.find((c) => c?.user?.type === 'Bot' && typeof c.body === 'string' && c.body.includes(marker))
      : null;
    if (existing && Number.isInteger(existing.id)) {
      await fetch(`https://api.github.com/repos/${repo}/issues/comments/${existing.id}`, {
        method: 'PATCH',
        ...fetchOpts,
        body: JSON.stringify({ body }),
      });
    } else {
      await fetch(base, { method: 'POST', ...fetchOpts, body: JSON.stringify({ body }) });
    }
  } catch (err) {
    console.warn('Warning: could not post PR comment:', scrubSecrets(err.message, [opts.githubToken]));
  }
}

async function main() {
  const WORKSPACE_ROOT = process.env.GITHUB_WORKSPACE || process.cwd();
  const API_KEY = sanitizeHeaderSecret(process.env.DEXMOND_API_KEY || '', 'DEXMOND_API_KEY');
  const API_BASE = validateApiBase(process.env.DEXMOND_API_BASE || 'https://dexmond.com');
  const SCAN_PATHS = (process.env.DEXMOND_SCAN_PATHS || '.').split(',').map((s) => s.trim()).filter(Boolean);
  const ENABLE_CWE_REVIEW = (process.env.DEXMOND_ENABLE_CWE_REVIEW || 'true') !== 'false';
  const ENABLE_FIREWALL_AUDIT = (process.env.DEXMOND_ENABLE_FIREWALL_AUDIT || 'false') === 'true';
  const ENABLE_MCP_AUDIT = (process.env.DEXMOND_ENABLE_MCP_AUDIT || 'true') !== 'false';
  const ENABLE_RLS_AUTOFIX = (process.env.DEXMOND_ENABLE_RLS_AUTOFIX || 'true') !== 'false';
  const FAIL_ON_FINDINGS = (process.env.DEXMOND_FAIL_ON_FINDINGS || 'true') !== 'false';
  const SARIF_OUTPUT = (process.env.DEXMOND_SARIF_OUTPUT || 'dexmond-gate.sarif').trim();
  const RLS_PATCH_OUTPUT = (process.env.DEXMOND_RLS_PATCH_OUTPUT || 'dexmond-rls-autofix.sql').trim();
  const GITHUB_TOKEN = sanitizeHeaderSecret(process.env.DEXMOND_GITHUB_TOKEN || '', 'DEXMOND_GITHUB_TOKEN');
  const DEMO_MODE = (process.env.DEXMOND_DEMO_MODE || 'false') === 'true';

  if (!API_KEY && !DEMO_MODE) {
    console.error('DEXMOND_API_KEY is required (or set demo_mode: "true" for a public preview scan).');
    process.exit(1);
  }

  const confinedSarif = SARIF_OUTPUT
    ? resolveConfinedPath(WORKSPACE_ROOT, SARIF_OUTPUT, { mustExist: false, allowDirectory: false })
    : '';
  const confinedRlsPatch = RLS_PATCH_OUTPUT
    ? resolveConfinedPath(WORKSPACE_ROOT, RLS_PATCH_OUTPUT, { mustExist: false, allowDirectory: false })
    : '';

  async function dexCall(service, operation, input) {
    const reqSignal = typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(30_000) : undefined;
    if (DEMO_MODE) {
      const res = await fetch(`${API_BASE}/api/demo.php`, {
        method: 'POST',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': `dexmond-gate-action/${ACTION_VERSION}`,
        },
        body: JSON.stringify({ demo: `${service}.${operation}`, input }),
        signal: reqSignal,
      });
      const json = await res.json();
      if (!res.ok || !json.ok) throw new Error(scrubSecrets(json.error || `Demo HTTP ${res.status}`, [API_KEY, GITHUB_TOKEN]));
      return json;
    }
    const res = await fetch(`${API_BASE}/api/v1/commerce.php`, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': API_KEY,
        'User-Agent': `dexmond-gate-action/${ACTION_VERSION}`,
        'Idempotency-Key': 'gha-' + crypto.randomBytes(10).toString('hex'),
      },
      body: JSON.stringify({ service, operation, input }),
      signal: reqSignal,
    });
    const json = await res.json();
    if (!res.ok || !json.ok) throw new Error(scrubSecrets(json.error || `HTTP ${res.status}`, [API_KEY, GITHUB_TOKEN]));
    return json;
  }

  const files = [];
  const collectStats = { skipped: [] };
  const truncatedFiles = [];
  for (const p of SCAN_PATHS) collectFiles(p, files, WORKSPACE_ROOT, collectStats);

  const rootReal = fs.realpathSync(WORKSPACE_ROOT);
  const readConfined = (rel) => fs.readFileSync(path.join(rootReal, rel), 'utf8');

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
      const dlpSlice = files.slice(0, 6);
      for (const extra of files.slice(6)) {
        collectStats.skipped.push({ path: extra, reason: 'demo_dlp_file_limit_exceeded' });
      }
      for (const f of dlpSlice) {
        const rawText = readConfined(f);
        if (rawText.length > 8000) truncatedFiles.push({ path: f, engine: 'shield.dlp_scan', bytes: rawText.length, limit: 8000 });
        const res = await dexCall('shield', 'dlp_scan', { text: rawText.slice(0, 8000), include_pii: false });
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
      const dlpItems = files.slice(0, 50).map((f) => {
        const rawText = readConfined(f);
        if (rawText.length > 8000) truncatedFiles.push({ path: f, engine: 'shield.dlp_batch', bytes: rawText.length, limit: 8000 });
        return { id: f, text: rawText.slice(0, 8000) };
      });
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
    const allSqlFiles = files.filter((x) => x.toLowerCase().endsWith('.sql'));
    const sqlFiles = allSqlFiles.slice(0, 15);
    for (const extra of allSqlFiles.slice(15)) {
      collectStats.skipped.push({ path: extra, reason: 'sql_file_limit_exceeded' });
    }
    for (const f of sqlFiles) {
      const sqlRaw = readConfined(f);
      let fileHasRlsAutofix = false;
      if (ENABLE_RLS_AUTOFIX) {
        // Local RLSGuard analyzes the full untruncated SQL file so padding cannot hide later tables/functions.
        const localRls = analyzeSqlRlsAutofix(sqlRaw, f);
        if (localRls.findings.length > 0) {
          fileHasRlsAutofix = true;
          sqlFailures++;
          normalizedFindings.push(...localRls.findings);
          rlsPatches.push(...localRls.patches);
        }
      }
      if (sqlRaw.length > 16000) {
        truncatedFiles.push({ path: f, engine: 'sqlalpha.audit', bytes: sqlRaw.length, limit: 16000 });
      }
      const aud = await dexCall('sqlalpha', 'audit', { sql: sqlRaw.slice(0, 16000) });
      if (aud.data?.safe_for_execution === false) {
        if (!fileHasRlsAutofix) sqlFailures++;
        for (const sf of aud.data?.findings || []) {
          const codeUpper = String(sf.code || 'VIOLATION').toUpperCase();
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

    // 3. 17-CWE Static Code Security Review
    if (ENABLE_CWE_REVIEW) {
      const allCodeFiles = files.filter((x) => CODE_EXT.has(path.extname(x).toLowerCase()));
      const codeCap = DEMO_MODE ? 3 : 10;
      const codeFiles = allCodeFiles.slice(0, codeCap);
      for (const extra of allCodeFiles.slice(codeCap)) {
        collectStats.skipped.push({ path: extra, reason: 'cwe_file_limit_exceeded' });
      }
      for (const f of codeFiles) {
        const codeRaw = readConfined(f);
        if (codeRaw.length > 3500) {
          truncatedFiles.push({ path: f, engine: 'ai.security_review', bytes: codeRaw.length, limit: 3500 });
        }
        const rev = await dexCall('ai', 'security_review', {
          code: codeRaw.slice(0, 3500),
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
        try { parsed = JSON.parse(readConfined(f)); } catch (_) { continue; }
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

    // 5. MCP 2025-06-18 Tool-Poisoning, Credential-Arg Leak & Annotation Audit
    if (ENABLE_MCP_AUDIT) {
      const jsonFiles = files.filter((x) => x.toLowerCase().endsWith('.json')).slice(0, 10);
      for (const f of jsonFiles) {
        let parsed = null;
        try { parsed = JSON.parse(readConfined(f)); } catch (_) { continue; }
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

  let relSarifFile = '';
  if (confinedSarif) {
    fs.mkdirSync(path.dirname(confinedSarif), { recursive: true });
    fs.writeFileSync(confinedSarif, JSON.stringify(buildSarif(normalizedFindings), null, 2));
    relSarifFile = path.relative(rootReal, confinedSarif).replace(/\\/g, '/');
  }

  let wroteRlsPatchFile = '';
  if (confinedRlsPatch && rlsPatches.length > 0) {
    fs.mkdirSync(path.dirname(confinedRlsPatch), { recursive: true });
    fs.writeFileSync(confinedRlsPatch, buildConsolidatedSqlPatch(rlsPatches));
    wroteRlsPatchFile = path.relative(rootReal, confinedRlsPatch).replace(/\\/g, '/');
  }

  const totalFindings = normalizedFindings.length;
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(
      process.env.GITHUB_OUTPUT,
      formatGithubOutputs({
        total_findings: totalFindings,
        sarif_file: relSarifFile,
        rls_patch_file: wroteRlsPatchFile,
      })
    );
  }

  const summary = {
    ok: totalFindings === 0,
    action_version: ACTION_VERSION,
    files_scanned: files.length,
    skipped_files: collectStats.skipped,
    truncated_files: truncatedFiles,
    total_findings: totalFindings,
    dlp_high_risk_items: dlpHighRiskItems,
    sql_audit_failures: sqlFailures,
    rls_autofix_patches: rlsPatches.length,
    cwe_findings: cweFindings,
    firewall_warnings: firewallWarnings,
    mcp_findings: mcpFindings,
    sarif_file: relSarifFile || null,
    rls_patch_file: wroteRlsPatchFile || null,
  };
  await upsertPrComment(summary, normalizedFindings, rlsPatches, {
    enableCweReview: ENABLE_CWE_REVIEW,
    enableMcpAudit: ENABLE_MCP_AUDIT,
    enableFirewallAudit: ENABLE_FIREWALL_AUDIT,
    demoMode: DEMO_MODE,
    githubToken: GITHUB_TOKEN,
  });
  console.log(JSON.stringify(summary, null, 2));

  if (FAIL_ON_FINDINGS && totalFindings > 0) {
    process.exit(1);
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  main().catch((err) => {
    console.error('Dexmond Security Gate error:', scrubSecrets(err.message, [process.env.DEXMOND_API_KEY, process.env.DEXMOND_GITHUB_TOKEN]));
    process.exit(1);
  });
}
