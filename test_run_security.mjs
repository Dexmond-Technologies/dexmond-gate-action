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

// 4. Markdown cell escaping prevents table/HTML breakout
const cell = escapeMarkdownCell('bad | `<script>`\nnext');
assert.ok(!cell.includes('\n'));
assert.ok(cell.includes('\\|'));
assert.ok(cell.includes('\\<script\\>'));

console.log('RUN_SECURITY_PASS: api_base HTTPS, path confinement, symlink refusal, annotation/output/markdown escaping verified');
