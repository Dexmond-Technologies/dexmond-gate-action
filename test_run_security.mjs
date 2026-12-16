import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  validateApiBase,
  sanitizeHeaderSecret,
  scrubSecrets,
  resolveConfinedPath,
  collectFiles,
  formatAnnotationLine,
  formatGithubOutputs,
  escapeMarkdownCell,
  buildReportMarkdown,
  upsertPrComment,
} from './run.mjs';

// 1. api_base HTTPS enforcement (prevents plaintext HTTP & SSRF key exfiltration)
assert.equal(validateApiBase('https://dexmond.com/'), 'https://dexmond.com');
assert.equal(validateApiBase('http://127.0.0.1:8080/'), 'http://127.0.0.1:8080');
assert.throws(() => validateApiBase('http://evil.example.com'), /non-HTTPS/i);
assert.throws(() => validateApiBase('http://169.254.169.254'), /non-HTTPS/i);
assert.throws(() => validateApiBase('https://user:pass@dexmond.com'), /credentials/i);
assert.throws(() => validateApiBase('https://dexmond.com?x=1'), /query string/i);
assert.throws(() => validateApiBase('https://dexmond.com#frag'), /query string/i);
assert.throws(() => sanitizeHeaderSecret('dx_live_abc\r\nX-Injected: 1', 'DEXMOND_API_KEY'), /Control characters/i);
assert.equal(
  scrubSecrets('Upstream error echoing dx_live_secret12345678 and ghs_token1234567890', ['dx_live_secret12345678']),
  'Upstream error echoing [REDACTED] and [REDACTED]',
);

// 2. Workspace path confinement & symlink refusal
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-gate-sec-'));
const outsideFile = path.join(os.tmpdir(), `dx-outside-${Date.now()}.env`);
try {
  fs.writeFileSync(outsideFile, 'SECRET=outside\n');
  fs.writeFileSync(path.join(tmpRoot, 'safe.sql'), 'CREATE TABLE public.ok (id int);');
  fs.symlinkSync(outsideFile, path.join(tmpRoot, 'evil.env'));

  assert.throws(() => resolveConfinedPath(tmpRoot, '../escape.sarif'), /traversal/i);
  assert.throws(() => resolveConfinedPath(tmpRoot, '/tmp/pwn.sarif'), /Absolute paths/i);
  assert.throws(() => resolveConfinedPath(tmpRoot, 'evil.env'), /Symlink rejected/i);
  assert.throws(() => resolveConfinedPath(tmpRoot, 'bad\nname.sarif'), /Control characters/i);

  const okSarif = resolveConfinedPath(tmpRoot, 'reports/out.sarif');
  assert.ok(okSarif.startsWith(fs.realpathSync(tmpRoot)));

  // collectFiles must skip symlinked evil.env and never escape workspace
  const collected = collectFiles('.', [], tmpRoot);
  assert.deepEqual(collected, ['safe.sql']);
  assert.deepEqual(collectFiles('../', [], tmpRoot), []);
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
  fs.rmSync(outsideFile, { force: true });
}

// 3. Workflow command annotation property escaping & GITHUB_OUTPUT newline sanitization
const ann = formatAnnotationLine({
  severity: 'high',
  file: 'a,b:c\n::add-mask::secret',
  line: 3,
  ruleId: 'RULE,1:2',
  message: 'line1\n::set-env::pwn',
});
assert.ok(!ann.includes('\n'));
assert.ok(ann.includes('file=a%2Cb%3Ac%0A%3A%3Aadd-mask%3A%3Asecret'));
assert.ok(ann.includes('title=RULE%2C1%3A2'));

const ghOut = formatGithubOutputs({ total_findings: 2, sarif_file: 'out.sarif\ninjected=1' });
assert.equal(ghOut.trim().split('\n').length, 2);
assert.ok(ghOut.includes('sarif_file=out.sarifinjected=1'));

// 4. Markdown cell escaping prevents table/HTML/link breakout (GATE-4)
const cell = escapeMarkdownCell('bad | `<script>` [Phish](https://evil.example) ![img](https://evil.example/x.png)\nnext');
assert.ok(!cell.includes('\n'));
assert.ok(cell.includes('\\|'));
assert.ok(cell.includes('\\<script\\>'));
assert.ok(cell.includes('\\[Phish\\]\\(https://evil.example\\)'));
assert.ok(cell.includes('\\!\\[img\\]\\(https://evil.example/x.png\\)'));

// 5. GATE-3: Oversized (>32 KiB), symlinked, and count-capped files are recorded in stats.skipped + surfaced in report
const covRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-gate-cov-'));
try {
  fs.writeFileSync(path.join(covRoot, 'oversized.sql'), 'CREATE TABLE public.big (id int);\n' + ' '.repeat(34000));
  fs.writeFileSync(path.join(covRoot, 'small.sql'), 'CREATE TABLE public.small (id int);');
  const covStats = { skipped: [] };
  const covFiles = collectFiles('.', [], covRoot, covStats);
  assert.deepEqual(covFiles, ['small.sql']);
  assert.ok(covStats.skipped.some((s) => s.path === 'oversized.sql' && s.reason === 'exceeds_max_bytes'));

  const covMd = buildReportMarkdown(
    { total_findings: 0, files_scanned: 1, skipped_files: covStats.skipped, truncated_files: [{ path: 'small.sql', engine: 'sqlalpha.audit', bytes: 20000, limit: 16000 }] },
    [],
    [],
    { enableCweReview: true, enableMcpAudit: true, enableFirewallAudit: false, demoMode: false },
  );
  assert.ok(covMd.includes('Partial scan coverage'));
  assert.ok(covMd.includes('1 file(s) skipped'));
  assert.ok(covMd.includes('1 remote scan payload(s) truncated'));
} finally {
  fs.rmSync(covRoot, { recursive: true, force: true });
}

// 6. GATE-4: upsertPrComment must ignore non-Bot attacker comment spoofing marker (POST fresh instead of PATCH)
const evDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dx-gate-pr-'));
const origFetch = globalThis.fetch;
const origRepo = process.env.GITHUB_REPOSITORY;
const origEv = process.env.GITHUB_EVENT_PATH;
try {
  const evFile = path.join(evDir, 'event.json');
  fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 42 } }));
  process.env.GITHUB_REPOSITORY = 'Dexmond-Technologies/demo';
  process.env.GITHUB_EVENT_PATH = evFile;

  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method || 'GET' });
    if (!init.method || init.method === 'GET') {
      return {
        ok: true,
        json: async () => [
          { id: 999, user: { type: 'User', login: 'attacker' }, body: '<!-- dexmond-gate-report --> spoofed' },
        ],
      };
    }
    return { ok: true, json: async () => ({ id: 1001 }) };
  };
  await upsertPrComment(
    { total_findings: 0, files_scanned: 1, skipped_files: [], truncated_files: [] },
    [],
    [],
    { enableCweReview: false, enableMcpAudit: false, enableFirewallAudit: false, demoMode: false, githubToken: 'ghs_testtoken123456' },
  );
  assert.equal(calls.length, 2);
  assert.equal(calls[1].method, 'POST', 'Must POST new comment instead of PATCHing attacker User comment');
  assert.ok(!calls[1].url.includes('/comments/999'));
} finally {
  globalThis.fetch = origFetch;
  if (origRepo === undefined) delete process.env.GITHUB_REPOSITORY; else process.env.GITHUB_REPOSITORY = origRepo;
  if (origEv === undefined) delete process.env.GITHUB_EVENT_PATH; else process.env.GITHUB_EVENT_PATH = origEv;
  fs.rmSync(evDir, { recursive: true, force: true });
}

console.log('RUN_SECURITY_PASS: api_base HTTPS, path confinement, symlink refusal, GATE-3 coverage visibility, GATE-4 Bot-only PR upsert & markdown escaping verified');

// 7. PLG CTA: appears only on demoMode or partial coverage, suppressed on clean live_api runs
{
  const demoMd = buildReportMarkdown({ total_findings: 0, files_scanned: 3, skipped_files: [], truncated_files: [] }, [], [], { enableCweReview: false, enableMcpAudit: false, enableFirewallAudit: false, demoMode: true });
  assert.ok(demoMd.includes("enterprise-pilot.html?src=gate-action"), "Expected contextual Team CTA in demoMode");
  const cleanLiveMd = buildReportMarkdown({ total_findings: 0, files_scanned: 3, skipped_files: [], truncated_files: [] }, [], [], { enableCweReview: false, enableMcpAudit: false, enableFirewallAudit: false, demoMode: false });
  assert.ok(!cleanLiveMd.includes("enterprise-pilot.html?src=gate-action"), "Must not spam CTA on full-coverage live_api run");
}
