import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { formatCycloneDx, formatMarkdown, formatSarif, formatTable } from '../src/formatters.mjs';
import { scanDirectory } from '../src/scanner.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const CLI = join(ROOT, 'bin', 'zerocbom.mjs');
const FIXTURES = join(ROOT, 'tests', 'fixtures');

test('CycloneDX 1.7 formatter produces valid cryptographic-asset CBOM JSON', () => {
  const report = scanDirectory(FIXTURES, { includeTests: true });
  const bom = JSON.parse(formatCycloneDx(report));

  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.7');
  assert.ok(bom.serialNumber.startsWith('urn:uuid:'));
  assert.equal(bom.metadata.tools.components[0].name, 'zerocbom');
  assert.equal(bom.metadata.tools.components[0].hashes[0].alg, 'SHA-256');
  assert.ok(Array.isArray(bom.components) && bom.components.length >= 12);

  for (const comp of bom.components) {
    assert.equal(comp.type, 'cryptographic-asset');
    assert.ok(['algorithm', 'protocol'].includes(comp.cryptoProperties.assetType));
    if (comp.cryptoProperties.assetType === 'algorithm') {
      assert.ok(typeof comp.cryptoProperties.algorithmProperties.primitive === 'string');
      assert.ok(typeof comp.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel === 'number');
    } else {
      assert.ok(typeof comp.cryptoProperties.protocolProperties.type === 'string');
    }
  }
});

test('SARIF 2.1.0 formatter maps P0->error, P1->warning, P2->note and omits SAFE', () => {
  const report = scanDirectory(FIXTURES, { includeTests: true });
  const sarif = JSON.parse(formatSarif(report));

  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'ZeroCBOM');
  assert.ok(sarif.runs[0].tool.driver.rules.length >= 15);
  assert.ok(sarif.runs[0].results.length > 0);

  const levels = new Set(sarif.runs[0].results.map((r) => r.level));
  assert.ok(levels.has('error'));
  assert.ok(levels.has('warning'));
  assert.ok(levels.has('note'));
  assert.ok(!levels.has('none'), 'SAFE findings must not clutter SARIF alerts');
});

test('table and markdown formatters render clean summaries with PQCheck companion link', () => {
  const report = scanDirectory(FIXTURES, { includeTests: true });
  const table = formatTable(report);
  const md = formatMarkdown(report);
  assert.ok(table.includes('ZeroCBOM v0.2.0'));
  assert.ok(table.includes('https://pqcheck.vercel.app'));
  assert.ok(md.includes('## ZeroCBOM v0.2.0'));
  assert.ok(md.includes('ZC-P0-AWS-ALB-MISSING-POLICY'));
});

test('CLI exit codes: --fail-on p0 exits 1 on P0 fixtures, --fail-on none exits 0, sarif+numbers-only exits 2', () => {
  const failRun = spawnSync(process.execPath, [CLI, 'scan', FIXTURES, '--include-tests', '--fail-on', 'p0', '--format', 'json'], {
    encoding: 'utf8',
  });
  assert.equal(failRun.status, 1, 'should exit 1 when P0 findings exist and --fail-on p0');
  const parsed = JSON.parse(failRun.stdout);
  assert.ok(parsed.countsByTier.P0 > 0);

  const okRun = spawnSync(process.execPath, [CLI, 'scan', FIXTURES, '--include-tests', '--numbers-only', '--fail-on', 'none', '--format', 'json'], {
    encoding: 'utf8',
  });
  assert.equal(okRun.status, 0);
  const parsedNum = JSON.parse(okRun.stdout);
  assert.equal(parsedNum.numbersOnly, true);

  const badCombo = spawnSync(process.execPath, [CLI, 'scan', FIXTURES, '--numbers-only', '--format', 'sarif'], {
    encoding: 'utf8',
  });
  assert.equal(badCombo.status, 2, 'should reject --numbers-only with --format sarif');

  const verRun = spawnSync(process.execPath, [CLI, 'version'], { encoding: 'utf8' });
  assert.equal(verRun.status, 0);
  assert.ok(verRun.stdout.includes('zerocbom v0.2.0'));
});
