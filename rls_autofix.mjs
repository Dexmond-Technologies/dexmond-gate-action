/**
 * Deterministic Supabase & PostgreSQL RLS Auto-Fix Patch Engine (Zero Dependencies)
 * Detects missing ENABLE/FORCE ROW LEVEL SECURITY, permissive USING(true)/WITH CHECK(true)
 * policies, overly broad GRANT ALL TO anon/PUBLIC, SECURITY DEFINER functions without
 * locked search_path, and COPY ... PROGRAM RCE sinks, emitting exact copy-paste SQL fixes.
 */

const TEMP_PREFIX_RE = /\b(?:TEMP|TEMPORARY)\s+$/i;
const PERMISSIVE_USING_RE = /\bUSING\s*\(\s*true\s*\)/i;
const PERMISSIVE_CHECK_RE = /\bWITH\s+CHECK\s*\(\s*true\s*\)/i;
const ANON_OR_PUBLIC_RE = /\b(?:anon|public)\b/i;
const SECURITY_DEFINER_RE = /\bSECURITY\s+DEFINER\b/i;
const SET_SEARCH_PATH_RE = /\bSET\s+search_path\b/i;
const COPY_WORD_RE = /\bCOPY\b/i;
const ALTER_RLS_RE = /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_."]+)\s+(ENABLE|FORCE)\s+ROW\s+LEVEL\s+SECURITY\b/gi;
const CREATE_TABLE_RE = /\bCREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)\s*\(/gi;
const POLICY_HEADER_RE = /\bCREATE\s+POLICY\s+(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+([a-zA-Z0-9_."]+)/gi;
const GRANT_HEADER_RE = /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+(?:TABLE\s+)?([a-zA-Z0-9_."]+)\s+TO\b/gi;
const FN_HEADER_RE = /\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_."]+)\s*\(/gi;
const DOLLAR_TAG_RE = /\$[a-zA-Z0-9_]*\$/g;
const COPY_PROG_RE = /\b(?:FROM|TO)\s+PROGRAM\b/gi;

const SQL_TOKEN_OR_COMMENT_RE = /'[^']*(?:'|$)|"[^"]*(?:"|$)|--[^\n]*|\/\*[\s\S]*?(?:\*\/|$)/g;

function stripSqlCommentsPreserveLines(sql) {
  if (sql.indexOf('--') === -1 && sql.indexOf('/*') === -1) return sql;
  return sql.replace(SQL_TOKEN_OR_COMMENT_RE, (m) => {
    const c0 = m.charCodeAt(0);
    if (c0 === 45) return ' '.repeat(m.length); // -- line comment
    if (c0 === 47) return m.indexOf('\n') === -1 ? ' '.repeat(m.length) : m.replace(/[^\n]/g, ' '); // /* block comment */
    return m; // quoted string or identifier
  });
}

function buildLineIndex(text) {
  const newlines = [];
  let pos = text.indexOf('\n');
  while (pos !== -1) {
    newlines.push(pos);
    pos = text.indexOf('\n', pos + 1);
  }
  return newlines;
}

function lineNumberAt(newlines, index) {
  let lo = 0;
  let hi = newlines.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (newlines[mid] < index) lo = mid + 1;
    else hi = mid;
  }
  return lo + 1;
}

function normalizeTableRef(raw) {
  if (!raw) return '';
  let s = String(raw);
  if (s.indexOf('"') !== -1) s = s.replace(/"/g, '');
  s = s.trim().toLowerCase();
  if (!s) return '';
  const dot = s.indexOf('.');
  if (dot === -1) return `public.${s}`;
  const schema = s.slice(0, dot).trim();
  const rest = s.slice(dot + 1).trim();
  if (!schema) return rest ? `public.${rest}` : '';
  if (!rest) return `public.${schema}`;
  const dot2 = rest.indexOf('.');
  const table = dot2 === -1 ? rest : rest.slice(0, dot2).trim();
  return table ? `${schema}.${table}` : `public.${schema}`;
}

function shortTableName(qualified) {
  const parts = qualified.split('.');
  return parts[parts.length - 1];
}

/**
 * Analyze a single SQL migration/schema file for Supabase & PostgreSQL RLS vulnerabilities
 * and produce line-accurate findings + exact copy-paste SQL remediation patches.
 */
export function analyzeSqlRlsAutofix(sql, filePath = 'migration.sql') {
  const text = String(sql || '');
  const clean = stripSqlCommentsPreserveLines(text);
  let newlines = null;
  const getLine = (idx) => {
    if (newlines === null) newlines = buildLineIndex(clean);
    return lineNumberAt(newlines, idx);
  };
  const findings = [];
  const patches = [];

  // 1. Collect all tables with ENABLE / FORCE ROW LEVEL SECURITY (single pass)
  const enabledTables = new Set();
  const forcedTables = new Set();

  ALTER_RLS_RE.lastIndex = 0;
  let am;
  while ((am = ALTER_RLS_RE.exec(clean)) !== null) {
    const tbl = normalizeTableRef(am[1]);
    if (am[2].charCodeAt(0) === 69 || am[2].charCodeAt(0) === 101) enabledTables.add(tbl);
    else forcedTables.add(tbl);
  }

  // 2. Inspect CREATE TABLE statements (ignore TEMP/TEMPORARY tables)
  CREATE_TABLE_RE.lastIndex = 0;
  const seenTables = new Set();
  let cm;
  while ((cm = CREATE_TABLE_RE.exec(clean)) !== null) {
    const prefix = clean.slice(Math.max(0, cm.index - 20), cm.index);
    if (TEMP_PREFIX_RE.test(prefix)) continue;

    const tbl = normalizeTableRef(cm[1]);
    if (!tbl || seenTables.has(tbl)) continue;
    seenTables.add(tbl);

    const line = getLine(cm.index);
    const shortName = shortTableName(tbl);

    if (!enabledTables.has(tbl)) {
      const sqlFix = [
        `ALTER TABLE ${tbl} ENABLE ROW LEVEL SECURITY;`,
        `ALTER TABLE ${tbl} FORCE ROW LEVEL SECURITY;`,
        '',
        `CREATE POLICY "${shortName}_owner_isolation"`,
        `  ON ${tbl}`,
        `  FOR ALL`,
        `  TO authenticated`,
        `  USING (auth.uid() = user_id)`,
        `  WITH CHECK (auth.uid() = user_id);`,
      ].join('\n');

      findings.push({
        engine: 'rlsguard.autofix',
        file: filePath,
        line,
        ruleId: 'DEXMOND_RLS_MISSING_ENABLE',
        severity: 'critical',
        cwe: 'CWE-862',
        remediation: `Enable and force PostgreSQL RLS on ${tbl} and add an explicit tenant/owner policy.`,
        sqlFix,
        message: `Table ${tbl} is created without ENABLE ROW LEVEL SECURITY — exposed to PostgREST/Supabase API reads/writes by default.`,
      });
      patches.push({ file: filePath, line, ruleId: 'DEXMOND_RLS_MISSING_ENABLE', title: `Enable & Force RLS on ${tbl}`, sql: sqlFix });
    } else if (!forcedTables.has(tbl)) {
      const sqlFix = `ALTER TABLE ${tbl} FORCE ROW LEVEL SECURITY;`;
      findings.push({
        engine: 'rlsguard.autofix',
        file: filePath,
        line,
        ruleId: 'DEXMOND_RLS_MISSING_FORCE',
        severity: 'medium',
        cwe: 'CWE-862',
        remediation: `Add FORCE ROW LEVEL SECURITY on ${tbl} so table owners cannot silently bypass RLS.`,
        sqlFix,
        message: `Table ${tbl} enables RLS without FORCE ROW LEVEL SECURITY (table owner roles bypass policies).`,
      });
      patches.push({ file: filePath, line, ruleId: 'DEXMOND_RLS_MISSING_FORCE', title: `Force RLS on ${tbl}`, sql: sqlFix });
    }
  }

  // 3. Detect overly permissive CREATE POLICY ... USING (true) / WITH CHECK (true) (linear scan, ReDoS-safe)
  POLICY_HEADER_RE.lastIndex = 0;
  let pm;
  while ((pm = POLICY_HEADER_RE.exec(clean)) !== null) {
    const headerEnd = pm.index + pm[0].length;
    const semiIdx = clean.indexOf(';', headerEnd);
    if (semiIdx === -1) break;
    POLICY_HEADER_RE.lastIndex = semiIdx + 1;

    const policyName = (pm[1] || pm[2] || 'policy').trim();
    const tbl = normalizeTableRef(pm[3]);
    const clause = clean.slice(headerEnd, semiIdx);
    const hasPermissiveUsing = PERMISSIVE_USING_RE.test(clause);
    const hasPermissiveCheck = PERMISSIVE_CHECK_RE.test(clause);
    if (!hasPermissiveUsing && !hasPermissiveCheck) continue;

    const line = getLine(pm.index);
    const sqlFix = [
      `DROP POLICY IF EXISTS "${policyName}" ON ${tbl};`,
      `CREATE POLICY "${policyName}"`,
      `  ON ${tbl}`,
      `  FOR ALL`,
      `  TO authenticated`,
      `  USING (auth.uid() = user_id)`,
      `  WITH CHECK (auth.uid() = user_id);`,
    ].join('\n');

    findings.push({
      engine: 'rlsguard.autofix',
      file: filePath,
      line,
      ruleId: 'DEXMOND_RLS_PERMISSIVE_TRUE',
      severity: 'high',
      cwe: 'CWE-284',
      remediation: `Replace permissive USING(true)/WITH CHECK(true) on policy "${policyName}" (${tbl}) with an authenticated owner/tenant predicate.`,
      sqlFix,
      message: `Permissive RLS policy "${policyName}" on ${tbl} allows unrestricted access via USING(true) or WITH CHECK(true).`,
    });
    patches.push({ file: filePath, line, ruleId: 'DEXMOND_RLS_PERMISSIVE_TRUE', title: `Tighten permissive policy "${policyName}" on ${tbl}`, sql: sqlFix });
  }

  // 4. Detect GRANT ALL ... TO anon / PUBLIC (linear scan, ReDoS-safe)
  GRANT_HEADER_RE.lastIndex = 0;
  let gm;
  while ((gm = GRANT_HEADER_RE.exec(clean)) !== null) {
    const headerEnd = gm.index + gm[0].length;
    const semiIdx = clean.indexOf(';', headerEnd);
    if (semiIdx === -1) break;
    GRANT_HEADER_RE.lastIndex = semiIdx + 1;

    const tbl = normalizeTableRef(gm[1]);
    const grantees = clean.slice(headerEnd, semiIdx);
    if (!ANON_OR_PUBLIC_RE.test(grantees)) continue;

    const line = getLine(gm.index);
    const sqlFix = `REVOKE ALL ON TABLE ${tbl} FROM anon, PUBLIC;`;
    findings.push({
      engine: 'rlsguard.autofix',
      file: filePath,
      line,
      ruleId: 'DEXMOND_RLS_ANON_GRANT',
      severity: 'high',
      cwe: 'CWE-732',
      remediation: `Revoke blanket privileges granted to anon/PUBLIC on ${tbl}.`,
      sqlFix,
      message: `Excessive GRANT ALL on ${tbl} to anon/PUBLIC exposes direct unauthenticated table mutations.`,
    });
    patches.push({ file: filePath, line, ruleId: 'DEXMOND_RLS_ANON_GRANT', title: `Revoke anon/PUBLIC grants on ${tbl}`, sql: sqlFix });
  }

  // 5. Detect SECURITY DEFINER functions missing SET search_path (linear scan, ReDoS-safe)
  FN_HEADER_RE.lastIndex = 0;
  let fm;
  while ((fm = FN_HEADER_RE.exec(clean)) !== null) {
    const openParenIdx = fm.index + fm[0].length - 1;
    const closeParenIdx = clean.indexOf(')', openParenIdx + 1);
    if (closeParenIdx === -1) break;

    DOLLAR_TAG_RE.lastIndex = closeParenIdx + 1;
    const dollarMatch = DOLLAR_TAG_RE.exec(clean);
    if (!dollarMatch) break;

    const headerSegment = clean.slice(closeParenIdx + 1, dollarMatch.index);
    FN_HEADER_RE.lastIndex = dollarMatch.index + dollarMatch[0].length;

    if (!SECURITY_DEFINER_RE.test(headerSegment)) continue;
    if (SET_SEARCH_PATH_RE.test(headerSegment)) continue;

    const fnSig = `${fm[1]}${clean.slice(openParenIdx, closeParenIdx + 1)}`.replace(/\s+/g, ' ').trim();
    const line = getLine(fm.index);
    const sqlFix = `ALTER FUNCTION ${fnSig} SET search_path = '';`;
    findings.push({
      engine: 'rlsguard.autofix',
      file: filePath,
      line,
      ruleId: 'DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH',
      severity: 'high',
      cwe: 'CWE-426',
      remediation: `Lock search_path on SECURITY DEFINER function ${fnSig} to prevent schema-shadowing privilege escalation.`,
      sqlFix,
      message: `SECURITY DEFINER function ${fnSig} does not pin SET search_path = ''.`,
    });
    patches.push({ file: filePath, line, ruleId: 'DEXMOND_SQL_SECURITY_DEFINER_SEARCH_PATH', title: `Pin search_path on ${fnSig}`, sql: sqlFix });
  }

  // 6. Detect COPY ... FROM/TO PROGRAM RCE sink (anchor on FROM/TO PROGRAM for zero backtracking)
  COPY_PROG_RE.lastIndex = 0;
  let cpm;
  while ((cpm = COPY_PROG_RE.exec(clean)) !== null) {
    const winStart = Math.max(0, cpm.index - 160);
    const before = clean.slice(winStart, cpm.index);
    const copyMatch = COPY_WORD_RE.exec(before);
    if (!copyMatch) continue;
    const line = getLine(winStart + copyMatch.index);
    const sqlFix = '-- Remove COPY ... PROGRAM immediately (arbitrary OS command execution on database host).';
    findings.push({
      engine: 'rlsguard.autofix',
      file: filePath,
      line,
      ruleId: 'DEXMOND_SQL_COPY_PROGRAM_RCE',
      severity: 'critical',
      cwe: 'CWE-78',
      remediation: 'Remove COPY ... FROM/TO PROGRAM; it executes arbitrary shell commands on the PostgreSQL server.',
      sqlFix,
      message: 'PostgreSQL COPY ... PROGRAM RCE sink detected in SQL file.',
    });
    patches.push({ file: filePath, line, ruleId: 'DEXMOND_SQL_COPY_PROGRAM_RCE', title: 'Remove COPY ... PROGRAM RCE sink', sql: sqlFix });
  }

  return { findings, patches };
}

/**
 * Render a clean Markdown section with ready-to-apply SQL remediation patches
 * for GitHub PR comments and GITHUB_STEP_SUMMARY.
 */
export function buildRlsPatchMarkdown(patches) {
  if (!Array.isArray(patches) || patches.length === 0) return '';
  const blocks = patches.slice(0, 15).map((p) => [
    `#### \`${p.ruleId}\` — ${p.title} (\`${p.file}:${p.line}\`)`,
    '```sql',
    p.sql,
    '```',
  ].join('\n'));
  return [
    '<details open>',
    `<summary><strong>🛠️ RLSGuard Auto-Fix SQL Patches (${patches.length} ready-to-apply migration fix${patches.length === 1 ? '' : 'es'})</strong></summary>`,
    '',
    ...blocks,
    '</details>',
  ].join('\n');
}

/**
 * Render a single consolidated .sql migration remediation file.
 */
export function buildConsolidatedSqlPatch(patches) {
  if (!Array.isArray(patches) || patches.length === 0) return '';
  const header = [
    '-- Dexmond RLSGuard Auto-Fix Remediation Migration',
    '-- Review owner column names (e.g. user_id / tenant_id) before applying in production.',
    'BEGIN;',
    '',
  ];
  const body = patches.map((p) => `-- [${p.ruleId}] ${p.file}:${p.line} — ${p.title}\n${p.sql}\n`);
  return [...header, ...body, 'COMMIT;', ''].join('\n');
}
