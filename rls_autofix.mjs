/**
 * Deterministic Supabase & PostgreSQL RLS Auto-Fix Patch Engine (Zero Dependencies)
 * Detects missing ENABLE/FORCE ROW LEVEL SECURITY, permissive USING(true)/WITH CHECK(true)
 * policies, overly broad GRANT ALL TO anon/PUBLIC, SECURITY DEFINER functions without
 * locked search_path, and COPY ... PROGRAM RCE sinks, emitting exact copy-paste SQL fixes.
 */

function stripSqlCommentsPreserveLines(sql) {
  let out = '';
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];
    if (!inSingle && !inDouble && ch === '-' && next === '-') {
      while (i < sql.length && sql[i] !== '\n') {
        out += ' ';
        i++;
      }
      continue;
    }
    if (!inSingle && !inDouble && ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < sql.length && !(sql[i] === '*' && sql[i + 1] === '/')) {
        out += sql[i] === '\n' ? '\n' : ' ';
        i++;
      }
      if (i < sql.length) {
        out += '  ';
        i += 2;
      }
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    }
    out += ch;
    i++;
  }
  return out;
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

function normalizeTableRef(raw) {
  const cleaned = String(raw || '').trim().replace(/"/g, '');
  if (!cleaned) return '';
  const parts = cleaned.split('.').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 1) return `public.${parts[0].toLowerCase()}`;
  return `${parts[0].toLowerCase()}.${parts[1].toLowerCase()}`;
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
  const findings = [];
  const patches = [];

  // 1. Collect all tables with ENABLE / FORCE ROW LEVEL SECURITY
  const enabledTables = new Set();
  const forcedTables = new Set();

  const enableRe = /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_."]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b/gi;
  for (const m of clean.matchAll(enableRe)) {
    enabledTables.add(normalizeTableRef(m[1]));
  }
  const forceRe = /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_."]+)\s+FORCE\s+ROW\s+LEVEL\s+SECURITY\b/gi;
  for (const m of clean.matchAll(forceRe)) {
    forcedTables.add(normalizeTableRef(m[1]));
  }

  // 2. Inspect CREATE TABLE statements (ignore TEMP/TEMPORARY tables)
  const createTableRe = /\bCREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)\s*\(/gi;
  const seenTables = new Set();
  for (const m of clean.matchAll(createTableRe)) {
    const prefix = clean.slice(Math.max(0, m.index - 20), m.index);
    if (/\b(?:TEMP|TEMPORARY)\s+$/i.test(prefix)) continue;

    const tbl = normalizeTableRef(m[1]);
    if (!tbl || seenTables.has(tbl)) continue;
    seenTables.add(tbl);

    const line = lineNumberAt(clean, m.index);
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

  // 3. Detect overly permissive CREATE POLICY ... USING (true) / WITH CHECK (true)
  const policyRe = /\bCREATE\s+POLICY\s+(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+([a-zA-Z0-9_."]+)([\s\S]*?);/gi;
  for (const m of clean.matchAll(policyRe)) {
    const policyName = (m[1] || m[2] || 'policy').trim();
    const tbl = normalizeTableRef(m[3]);
    const clause = m[4] || '';
    const hasPermissiveUsing = /\bUSING\s*\(\s*true\s*\)/i.test(clause);
    const hasPermissiveCheck = /\bWITH\s+CHECK\s*\(\s*true\s*\)/i.test(clause);
    if (!hasPermissiveUsing && !hasPermissiveCheck) continue;

    const line = lineNumberAt(clean, m.index);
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

  // 4. Detect GRANT ALL ... TO anon / PUBLIC
  const grantRe = /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+(?:TABLE\s+)?([a-zA-Z0-9_."]+)\s+TO\s+([^;]+);/gi;
  for (const m of clean.matchAll(grantRe)) {
    const tbl = normalizeTableRef(m[1]);
    const grantees = m[2] || '';
    if (!/\b(?:anon|public)\b/i.test(grantees)) continue;

    const line = lineNumberAt(clean, m.index);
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

  // 5. Detect SECURITY DEFINER functions missing SET search_path
  const secDefRe = /\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_."]+\s*\([^)]*\))([\s\S]*?)\bSECURITY\s+DEFINER\b([\s\S]*?)(?:\$\$|\$body\$|\$[a-zA-Z0-9_]*\$)/gi;
  for (const m of clean.matchAll(secDefRe)) {
    const fnSig = m[1].replace(/\s+/g, ' ').trim();
    const headerSegment = `${m[2] || ''} ${m[3] || ''}`;
    if (/\bSET\s+search_path\b/i.test(headerSegment)) continue;

    const line = lineNumberAt(clean, m.index);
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

  // 6. Detect COPY ... FROM/TO PROGRAM RCE sink
  const copyProgRe = /\bCOPY\b[\s\S]{0,160}\b(?:FROM|TO)\s+PROGRAM\b/gi;
  for (const m of clean.matchAll(copyProgRe)) {
    const line = lineNumberAt(clean, m.index);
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
