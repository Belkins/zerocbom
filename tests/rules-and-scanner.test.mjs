import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { formatCycloneDx, formatJson } from '../src/formatters.mjs';
import { redactLineExcerpt } from '../src/rules.mjs';
import { buildRemediationPlan, scanDirectory } from '../src/scanner.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const FIXTURES = join(ROOT, 'tests', 'fixtures');

test('static zero-egress proof: src/ and bin/ contain ZERO network or subprocess APIs', () => {
  const dirs = [join(ROOT, 'src'), join(ROOT, 'bin')];
  const forbidden = /\b(?:node:)?(?:http|https|http2|net|tls|dgram|dns|child_process)\b|\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b/;
  for (const dir of dirs) {
    for (const file of readdirSync(dir)) {
      if (!file.endsWith('.mjs')) continue;
      const src = readFileSync(join(dir, file), 'utf8');
      // Strip comments so docstrings mentioning TLS or HTTP don't false-trigger; check actual imports & calls
      const codeLines = src
        .split('\n')
        .filter((l) => !/^\s*(?:\/\/|\*|\/\*)/.test(l))
        .filter((l) => /\bimport\b|\brequire\b|\bfetch\s*\(|\bWebSocket\b|\bXMLHttpRequest\b/.test(l))
        .join('\n');
      assert.equal(
        forbidden.test(codeLines),
        false,
        `Forbidden network/subprocess API detected in ${file}:\n${codeLines}`,
      );
    }
  }
});

test('multi-language fixtures trigger all 4 Dec 2 NSA tiers accurately', () => {
  const report = scanDirectory(FIXTURES, { includeTests: true });
  assert.equal(report.zeroEgress, true);
  assert.equal(report.filesScanned, 6);

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));

  // P0 findings
  assert.ok(ruleIds.has('ZC-P0-AWS-ALB-MISSING-POLICY'), 'must catch AWS ALB missing ssl_policy trap');
  assert.ok(ruleIds.has('ZC-P0-AWS-ALB-LEGACY-POLICY'), 'must catch ELBSecurityPolicy-2016-08');
  assert.ok(ruleIds.has('ZC-P0-NGINX-CLASSICAL-CURVE'), 'must catch classical ssl_ecdh_curve');
  assert.ok(ruleIds.has('ZC-P0-TLS-LEGACY-PROTOCOL'), 'must catch TLSv1.2-only NGINX');
  assert.ok(ruleIds.has('ZC-P0-WIREGUARD-NO-PSK'), 'must catch WireGuard [Peer] missing PresharedKey');
  assert.ok(ruleIds.has('ZC-P0-SSH-KEX-CLASSICAL'), 'must catch classical OpenSSH KexAlgorithms');
  assert.ok(ruleIds.has('ZC-P0-SSH-DRAFT-PQ-KEY'), 'must catch experimental @openssh.com ML-DSA draft key');
  assert.ok(ruleIds.has('ZC-P0-ECC-P256'), 'must catch ECC_NIST_P256 / prime256v1');
  assert.ok(ruleIds.has('ZC-P0-ECC-CURVE25519'), 'must catch bare Ed25519 / curve25519-sha256');
  assert.ok(ruleIds.has('ZC-P0-PAIRING-CRYPTO'), 'must catch BLS12-381 pairing curve');
  assert.ok(ruleIds.has('ZC-P0-LEGACY-WEAK'), 'must catch RSA_1024');

  // WireGuard should flag ONLY the first peer (missing PSK), NOT the second peer (has PSK)
  const wgHits = report.findings.filter((f) => f.ruleId === 'ZC-P0-WIREGUARD-NO-PSK');
  assert.equal(wgHits.length, 1, 'exactly 1 WireGuard peer lacks PresharedKey');

  // P1 findings
  assert.ok(ruleIds.has('ZC-P1-JWT-ECC256'), 'must catch JWT ES256 / EdDSA');
  assert.ok(ruleIds.has('ZC-P1-CERTMANAGER-P256'), 'must catch cert-manager ECDSA size 256');

  // P2 NSA interim stopgaps
  assert.ok(ruleIds.has('ZC-P2-STOPGAP-P384-P521'), 'must classify P-384 / ES384 as P2 interim stopgap');
  assert.ok(ruleIds.has('ZC-P2-STOPGAP-RSA'), 'must classify RSA_3072 as P2 interim stopgap');

  // SAFE verified PQ & anti-panic symmetric primitives
  assert.ok(ruleIds.has('ZC-SAFE-PQ-KEM'), 'must recognize X25519MLKEM768 / mlkem768x25519-sha256 as SAFE KEM');
  assert.ok(ruleIds.has('ZC-SAFE-PQ-SIGNATURE'), 'must recognize finalized OpenSSH 10.6 ssh-mldsa44-ed25519 as SAFE signature');
  assert.ok(ruleIds.has('ZC-SAFE-PQ-PROTOCOL'), 'must recognize AWS PQ-2025-09 ALB policy as SAFE protocol');
  assert.ok(ruleIds.has('ZC-SAFE-SYMMETRIC-AEAD'), 'must recognize AES-256-GCM / ChaCha20-Poly1305 as SAFE AEAD');

  // Ensure hybrid X25519MLKEM768 + TLSv1.3 line does NOT false-trigger classical/legacy rules
  const nginxClassical = report.findings.filter(
    (f) => f.file === 'nginx.conf' && f.ruleId === 'ZC-P0-NGINX-CLASSICAL-CURVE',
  );
  assert.equal(nginxClassical.length, 1);
  assert.equal(nginxClassical[0].line, 4);

  const nginxLegacyTls = report.findings.filter(
    (f) => f.file === 'nginx.conf' && f.ruleId === 'ZC-P0-TLS-LEGACY-PROTOCOL',
  );
  assert.equal(nginxLegacyTls.length, 1, 'ssl_protocols TLSv1.3 TLSv1.2; must NOT false-trigger TLS-legacy');
  assert.equal(nginxLegacyTls[0].line, 3);

  const nginxP256OnHybrid = report.findings.filter(
    (f) => f.file === 'nginx.conf' && f.ruleId === 'ZC-P0-ECC-P256' && f.line === 10,
  );
  assert.equal(nginxP256OnHybrid.length, 0, 'X25519MLKEM768:X25519:prime256v1 fallback must NOT false-trigger P-256');
});

test('secret redaction strips private keys, WireGuard PSKs, and API tokens from excerpts', () => {
  const redacted1 = redactLineExcerpt('PresharedKey = SUPERSECRETWIREGUARDPSKVALUE1234567890ABCDEF=');
  assert.ok(!redacted1.includes('SUPERSECRETWIREGUARDPSKVALUE'));
  assert.ok(redacted1.includes('[REDACTED]'));

  const redacted2 = redactLineExcerpt('const token = "sk-liveSecretToken1234567890abcd";');
  assert.ok(!redacted2.includes('liveSecretToken'));
  assert.ok(redacted2.includes('[REDACTED]'));

  const report = scanDirectory(FIXTURES, { includeTests: true });
  const serialized = formatJson(report);
  assert.ok(!serialized.includes('TESTONLYDUMMYPRIVATEKEYVALUE'), 'private key must never appear in report');
  assert.ok(!serialized.includes('SUPERSECRETWIREGUARDPSKVALUE'), 'WireGuard PSK must never appear in report');
});

test('--numbers-only guarantees ZERO file paths, ZERO excerpts, and ZERO repo names in JSON & CycloneDX', () => {
  const report = scanDirectory(FIXTURES, { includeTests: true, numbersOnly: true });
  assert.equal(report.numbersOnly, true);
  assert.equal(report.zeroEgress, true);
  assert.equal(report.findings, undefined);
  assert.equal(report.targetName, undefined);
  assert.ok(report.countsByTier.P0 > 0);
  assert.ok(report.toolSha256.length === 64);

  const jsonOut = formatJson(report);
  const cbomOut = formatCycloneDx(report);

  for (const forbiddenLeak of ['infra.tf', 'nginx.conf', 'wg0.conf', 'sshd_config', 'auth.ts', 'cert.yaml', 'fixtures', 'https_missing_policy']) {
    assert.ok(!jsonOut.includes(forbiddenLeak), `numbers-only JSON leaked "${forbiddenLeak}"`);
    assert.ok(!cbomOut.includes(forbiddenLeak), `numbers-only CycloneDX leaked "${forbiddenLeak}"`);
  }
});

test('buildRemediationPlan groups actionable findings P0 -> P1 -> P2 and omits SAFE', () => {
  const report = scanDirectory(FIXTURES, { includeTests: true });
  const plan = buildRemediationPlan(report);
  assert.ok(plan.totalActionableSteps >= 10);
  assert.ok(plan.steps.every((s) => s.tier !== 'SAFE'));
  assert.equal(plan.steps[0].tier, 'P0');
  assert.ok(plan.externalProbeHint.includes('https://pqcheck.vercel.app'));
});
