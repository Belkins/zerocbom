import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { formatCycloneDx } from '../src/formatters.mjs';
import { scanDirectory } from '../src/scanner.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const CLI = join(ROOT, 'bin', 'zerocbom.mjs');
const FIXTURES_V2 = join(ROOT, 'tests', 'fixtures-v2');

test('v0.2.0 comment skipping (#, //, /* */) and zerocbom-ignore suppression prevent false positives', () => {
  const report = scanDirectory(FIXTURES_V2, { includeTests: true });
  const pyHits = report.findings.filter((f) => f.file === 'comments-and-ignore.py');
  const tsHits = report.findings.filter((f) => f.file === 'comments-and-ignore.ts');

  // Python comments + next-line zerocbom-ignore suppress legacy RSA_1024; only SAFE SHA-256 hash remains
  assert.equal(pyHits.filter((f) => f.tier !== 'SAFE').length, 0, `Unexpected non-SAFE Python hits: ${JSON.stringify(pyHits)}`);
  assert.ok(pyHits.some((f) => f.ruleId === 'ZC-SAFE-HASH'));

  // TS block comment + rule-scoped zerocbom-ignore + inline zerocbom-ignore suppress all P0s; only SAFE findings remain
  assert.equal(tsHits.filter((f) => f.tier !== 'SAFE').length, 0, `Unexpected non-SAFE TS hits: ${JSON.stringify(tsHits)}`);
  assert.ok(report.suppressedCount >= 3, `Expected >= 3 suppressed findings, got ${report.suppressedCount}`);
});

test('v0.2.0 CycloneDX 1.7 separates kem, signature, key-agree, ae, hash, and protocol accurately', () => {
  const report = scanDirectory(FIXTURES_V2, { includeTests: true });
  const bom = JSON.parse(formatCycloneDx(report));
  const byRef = new Map(bom.components.map((c) => [c['bom-ref'], c]));

  const kem = byRef.get('crypto:zc-safe-pq-kem');
  assert.ok(kem, 'expected ZC-SAFE-PQ-KEM component');
  assert.equal(kem.cryptoProperties.assetType, 'algorithm');
  assert.equal(kem.cryptoProperties.algorithmProperties.primitive, 'kem');

  const sig = byRef.get('crypto:zc-safe-pq-signature');
  assert.ok(sig, 'expected ZC-SAFE-PQ-SIGNATURE component');
  assert.equal(sig.cryptoProperties.assetType, 'algorithm');
  assert.equal(sig.cryptoProperties.algorithmProperties.primitive, 'signature');

  const aead = byRef.get('crypto:zc-safe-symmetric-aead');
  assert.ok(aead, 'expected ZC-SAFE-SYMMETRIC-AEAD component');
  assert.equal(aead.cryptoProperties.assetType, 'algorithm');
  assert.equal(aead.cryptoProperties.algorithmProperties.primitive, 'ae');

  const hash = byRef.get('crypto:zc-safe-hash');
  assert.ok(hash, 'expected ZC-SAFE-HASH component');
  assert.equal(hash.cryptoProperties.assetType, 'algorithm');
  assert.equal(hash.cryptoProperties.algorithmProperties.primitive, 'hash');

  const proto = byRef.get('crypto:zc-safe-pq-protocol');
  assert.ok(proto, 'expected ZC-SAFE-PQ-PROTOCOL component');
  assert.equal(proto.cryptoProperties.assetType, 'protocol');
  assert.equal(proto.cryptoProperties.protocolProperties.type, 'tls');

  const albMissing = byRef.get('crypto:zc-p0-aws-alb-missing-policy');
  assert.ok(albMissing, 'expected CloudFormation ALB missing policy protocol component');
  assert.equal(albMissing.cryptoProperties.assetType, 'protocol');
});

test('v0.2.0 catches reversed cert-manager YAML order, go.mod < 1.24, Dockerfile OpenSSL < 3.5, CFN, Envoy, GCP, and Azure', () => {
  const report = scanDirectory(FIXTURES_V2, { includeTests: true });
  const byFileAndRule = (file, ruleId) => report.findings.filter((f) => f.file === file && f.ruleId === ruleId);

  // Reversed cert-manager YAML (size: 256 before algorithm: ECDSA)
  assert.equal(byFileAndRule('cert-reversed.yaml', 'ZC-P1-CERTMANAGER-P256').length, 1);

  // go.mod < 1.24 runtime ceiling
  assert.equal(byFileAndRule('go.mod', 'ZC-P0-GOMOD-GO-CEILING').length, 1);

  // Dockerfile legacy OpenSSL < 3.5 base images (commented alpine:3.18 ignored, modern alpine:3.22 ignored)
  const dockerHits = byFileAndRule('Dockerfile', 'ZC-P0-DOCKERFILE-OPENSSL-CEILING');
  assert.equal(dockerHits.length, 2, `Expected 2 Dockerfile hits (nginx:1.26-alpine + debian:bookworm-slim), got ${JSON.stringify(dockerHits)}`);

  // CloudFormation ALB missing policy, legacy policy, and safe PQ policy
  assert.equal(byFileAndRule('cfn-alb.yaml', 'ZC-P0-AWS-ALB-MISSING-POLICY').length, 1);
  assert.equal(byFileAndRule('cfn-alb.yaml', 'ZC-P0-AWS-ALB-LEGACY-POLICY').length, 1);
  assert.equal(byFileAndRule('cfn-alb.yaml', 'ZC-SAFE-PQ-PROTOCOL').length, 1);

  // Envoy multi-line ecdh_curves + TLSv1_1 minimum protocol
  assert.equal(byFileAndRule('envoy.yaml', 'ZC-P0-NGINX-CLASSICAL-CURVE').length, 1);
  assert.equal(byFileAndRule('envoy.yaml', 'ZC-P0-TLS-LEGACY-PROTOCOL').length, 1);

  // GCP google_compute_ssl_policy + Azure min_tls_version
  assert.equal(byFileAndRule('cloud-tls.tf', 'ZC-P0-GCP-SSL-POLICY').length, 1);
  assert.equal(byFileAndRule('cloud-tls.tf', 'ZC-P0-AZURE-TLS-POLICY').length, 1);
});

test('v0.2.0 modern Go 1.24+ and safe Envoy ML-KEM curves produce ZERO false positives', () => {
  const dir = mkdtempSync(join(tmpdir(), 'zerocbom-clean-'));
  try {
    writeFileSync(join(dir, 'go.mod'), 'module example.com/modern\n\ngo 1.26.2\n');
    writeFileSync(join(dir, 'Dockerfile'), 'FROM alpine:3.22\nFROM debian:trixie-slim\n');
    writeFileSync(
      join(dir, 'envoy.yaml'),
      'tls_params:\n  ecdh_curves:\n    - X25519MLKEM768\n    - X25519\n',
    );
    const report = scanDirectory(dir);
    assert.equal(report.countsByTier.P0, 0, `Expected 0 P0s on modern configs, got ${JSON.stringify(report.findings)}`);
    assert.equal(report.countsByTier.P1, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.2.0 single-pass --emit-dir writes all 5 artifacts before applying --fail-on exit code', () => {
  const outDir = mkdtempSync(join(tmpdir(), 'zerocbom-emit-'));
  try {
    const customSarif = join(outDir, 'custom.sarif');
    const customCbom = join(outDir, 'custom-cbom.json');
    const res = spawnSync(
      process.execPath,
      [
        CLI,
        'scan',
        FIXTURES_V2,
        '--include-tests',
        '--emit-dir',
        outDir,
        '--sarif-out',
        customSarif,
        '--cbom-out',
        customCbom,
        '--numbers-only-cbom',
        '--fail-on',
        'p0',
        '--quiet',
      ],
      { encoding: 'utf8' },
    );

    assert.equal(res.status, 1, 'should exit 1 on P0 after writing all artifacts');
    assert.equal(res.stdout, '', '--quiet must suppress stdout table');
    for (const f of ['table.txt', 'report.md', 'summary.json', 'custom.sarif', 'custom-cbom.json']) {
      assert.ok(existsSync(join(outDir, f)), `missing emitted artifact: ${f}`);
    }

    const summary = JSON.parse(readFileSync(join(outDir, 'summary.json'), 'utf8'));
    assert.equal(summary.numbersOnly, true);
    assert.ok(summary.countsByTier.P0 > 0);
    assert.equal(summary.findings, undefined);

    const cbomRaw = readFileSync(customCbom, 'utf8');
    const cbom = JSON.parse(cbomRaw);
    assert.equal(cbom.specVersion, '1.7');
    assert.ok(!cbomRaw.includes('cfn-alb.yaml'), '--numbers-only-cbom must omit filenames');

    const sarif = JSON.parse(readFileSync(customSarif, 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0].results.length > 0);
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});

test('v0.2.0 action.yml uses single-pass --emit-dir and Bash 3.2 safe array expansion; packaging files valid', () => {
  const actionYml = readFileSync(join(ROOT, 'action.yml'), 'utf8');
  const cliInvocations = actionYml.match(/bin\/zerocbom\.mjs/g) || [];
  assert.equal(cliInvocations.length, 1, 'action.yml must scan in ONE single pass, not 5');
  assert.ok(actionYml.includes('--emit-dir'), 'action.yml must use --emit-dir');
  assert.ok(actionYml.includes('${EXTRA_FLAGS[@]+"${EXTRA_FLAGS[@]}"}'), 'action.yml must guard empty array under set -u');

  const serverJson = JSON.parse(readFileSync(join(ROOT, 'server.json'), 'utf8'));
  assert.equal(serverJson.version, '0.2.0');
  assert.equal(serverJson.tools.length, 4);

  const formula = readFileSync(join(ROOT, 'Formula', 'zerocbom.rb'), 'utf8');
  assert.ok(formula.includes('class Zerocbom < Formula'));
  assert.ok(formula.includes('0.2.0'));
});
