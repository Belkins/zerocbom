/**
 * ZeroCBOM v0.2.0 Output Formatters:
 *   - table     (human-readable terminal report)
 *   - json      (structured full or strict --numbers-only JSON)
 *   - markdown  (GitHub PR comment / step summary)
 *   - sarif     (valid SARIF 2.1.0 for GitHub Code Scanning)
 *   - cyclonedx (valid CycloneDX 1.7 CBOM with accurate algorithm/protocol primitives)
 */

import { randomUUID } from 'node:crypto';
import { RULES, RULES_BY_ID, TIER_META } from './rules.mjs';
import { TOOL_NAME, TOOL_VERSION } from './scanner.mjs';

export function formatJson(report) {
  return JSON.stringify(report, null, 2) + '\n';
}

export function formatTable(report) {
  const lines = [];
  const c = report.countsByTier;
  lines.push(`ZeroCBOM v${report.toolVersion} · Local Zero-Egress NSA Dec 2 PQC Scanner`);
  lines.push('='.repeat(74));
  if (report.numbersOnly) {
    lines.push('Mode:          NUMBERS-ONLY (zero paths, zero snippets, zero repo names)');
  } else {
    lines.push(`Target:        ${report.targetName}`);
  }
  const suppressedPart = report.suppressedCount ? `  |  Suppressed: ${report.suppressedCount}` : '';
  lines.push(
    `Files scanned: ${report.filesScanned}  |  Posture grade: ${report.postureGrade}${suppressedPart}  |  Tool SHA-256: ${report.toolSha256.slice(0, 12)}`,
  );
  lines.push('-'.repeat(74));
  lines.push(`  P0 Immediate (HNDL / 256-bit ECC / IaC / Runtime): ${String(c.P0).padStart(4)}`);
  lines.push(`  P1 Short-Term Auth / Signing:                      ${String(c.P1).padStart(4)}`);
  lines.push(`  P2 NSA Interim Stopgap (RSA-3072+ / P-384+):       ${String(c.P2).padStart(4)}`);
  lines.push(`  SAFE Quantum-Resistant / Anti-Panic:               ${String(c.SAFE).padStart(4)}`);
  lines.push('-'.repeat(74));

  if (report.numbersOnly) {
    lines.push('Counts by Rule ID:');
    const entries = Object.entries(report.countsByRuleId).sort((a, b) => b[1] - a[1]);
    if (entries.length === 0) {
      lines.push('  (no cryptographic asset patterns detected)');
    } else {
      for (const [ruleId, count] of entries) {
        const tier = RULES_BY_ID[ruleId]?.tier || '?';
        lines.push(`  [${tier.padEnd(4)}] ${ruleId.padEnd(36)} ${String(count).padStart(4)}`);
      }
    }
    lines.push('');
    lines.push('External TLS/SSH live verification: https://pqcheck.vercel.app');
    return lines.join('\n') + '\n';
  }

  const findings = report.findings || [];
  if (findings.length === 0) {
    lines.push('No cryptographic asset patterns detected in scanned source/IaC files.');
  } else {
    for (const f of findings) {
      lines.push(`[${f.tier.padEnd(4)}] ${f.ruleId} · ${f.file}:${f.line}`);
      lines.push(`       ${f.title}`);
      lines.push(`       Match: ${f.excerpt}`);
      if (f.tier !== 'SAFE') {
        lines.push(`       Fix:   ${f.remediation}`);
      }
    }
  }

  if (report.truncated) {
    lines.push(`... truncated to ${findings.length} of ${report.totalFindings} total findings.`);
  }
  lines.push('');
  lines.push('Verify live external TLS 1.3 (X25519MLKEM768) & SSH posture: https://pqcheck.vercel.app');
  return lines.join('\n') + '\n';
}

export function formatMarkdown(report) {
  const c = report.countsByTier;
  const lines = [];
  lines.push(`## ZeroCBOM v${report.toolVersion} — Dec 2 NSA PQC Readiness Report`);
  lines.push('');
  lines.push(
    `- **Zero-Egress Guarantee:** Local execution only (zero network calls) · Tool SHA-256: \`${report.toolSha256.slice(0, 16)}\``,
  );
  if (!report.numbersOnly && report.targetName) {
    lines.push(`- **Repository:** \`${report.targetName}\` (${report.filesScanned} files scanned)`);
  } else {
    lines.push(`- **Mode:** \`--numbers-only\` (${report.filesScanned} files scanned; zero paths or excerpts included)`);
  }
  lines.push(`- **Code/IaC Posture Grade:** **${report.postureGrade}**`);
  if (report.suppressedCount) {
    lines.push(`- **Suppressed via \`zerocbom-ignore\`:** ${report.suppressedCount}`);
  }
  lines.push('');
  lines.push('| Tier | Meaning | Count |');
  lines.push('| :--- | :--- | ---: |');
  lines.push(
    `| **P0** | Immediate (Transport HNDL, AWS/GCP/Azure IaC traps, WireGuard no-PSK, Go/OpenSSL runtime ceilings, Dec 2 256-bit ECC / Pairing) | **${c.P0}** |`,
  );
  lines.push(`| **P1** | Short-Term Auth & Signing (JWT ES256/EdDSA, cert-manager P-256) | **${c.P1}** |`);
  lines.push(`| **P2** | NSA Interim Stopgap (RSA-3072/4096, P-384/P-521 — do NOT panic-swap to Ed25519) | **${c.P2}** |`);
  lines.push(`| **SAFE** | Verified Hybrid PQ KEM / FIPS 204-205 Signatures / PQ Protocols / Safe Symmetric & Hash | **${c.SAFE}** |`);
  lines.push('');

  if (!report.numbersOnly && report.findings && report.findings.length > 0) {
    lines.push('### Prioritized Findings');
    lines.push('');
    lines.push('| Tier | Rule | Location | Summary |');
    lines.push('| :--- | :--- | :--- | :--- |');
    for (const f of report.findings.slice(0, 80)) {
      const safeTitle = f.title.replace(/\|/g, '\\|');
      lines.push(`| **${f.tier}** | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${safeTitle} |`);
    }
    lines.push('');
  }

  lines.push(
    '> Pair this local CBOM with live external TLS 1.3 (`X25519MLKEM768`) & SSH verification at [PQCheck](https://pqcheck.vercel.app).',
  );
  return lines.join('\n') + '\n';
}

/**
 * Valid SARIF 2.1.0 for GitHub Code Scanning / Security tab.
 * Emits P0 (error), P1 (warning), and P2 (note). Omits SAFE items so Security tab stays noise-free.
 */
export function formatSarif(report) {
  const actionableRules = RULES.filter((r) => r.tier !== 'SAFE');
  const driverRules = actionableRules.map((r) => ({
    id: r.id,
    name: r.id.replace(/[^A-Za-z0-9]/g, ''),
    shortDescription: { text: r.title },
    fullDescription: { text: `${r.summary} ${r.nsaDec2Rationale}` },
    help: {
      text: `${r.remediation}\n\nExample:\n${r.remediationCode}`,
      markdown: `**NSA Dec 2 Rationale:** ${r.nsaDec2Rationale}\n\n**Remediation:** ${r.remediation}\n\n\`\`\`\n${r.remediationCode}\n\`\`\``,
    },
    defaultConfiguration: {
      level: TIER_META[r.tier].sarifLevel,
    },
    properties: {
      tags: ['security', 'cryptography', 'pqc', 'cbom', r.tier.toLowerCase(), r.category],
      tier: r.tier,
      'nsa-dec2-status': TIER_META[r.tier].nsaStatus,
    },
  }));

  const findings = (report.findings || []).filter((f) => f.tier !== 'SAFE');
  const results = findings.map((f) => ({
    ruleId: f.ruleId,
    level: TIER_META[f.tier].sarifLevel,
    message: {
      text: `${f.title}. ${f.remediation}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file },
          region: {
            startLine: f.line,
            snippet: { text: f.excerpt },
          },
        },
      },
    ],
    properties: {
      tier: f.tier,
      category: f.category,
      algorithm: f.algorithm?.name || f.ruleId,
      primitive: f.algorithm?.primitive || 'other',
    },
  }));

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ZeroCBOM',
            version: TOOL_VERSION,
            informationUri: 'https://pqcheck.vercel.app',
            rules: driverRules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}

/**
 * Valid CycloneDX 1.7 CBOM JSON with `cryptographic-asset` components and accurate
 * `cryptoProperties` distinguishing `assetType: "algorithm"` (kem, signature, key-agree,
 * ae, hash, other) from `assetType: "protocol"` (TLS/ALB/SSH/WireGuard/runtime configs).
 *
 * Strictly respects `numbersOnly` by omitting file paths & line occurrences when set.
 */
export function formatCycloneDx(report) {
  const byRule = new Map();

  if (report.numbersOnly) {
    for (const [ruleId, count] of Object.entries(report.countsByRuleId || {})) {
      const rule = RULES_BY_ID[ruleId];
      if (!rule) continue;
      byRule.set(ruleId, { rule, count, occurrences: [] });
    }
  } else {
    for (const f of report.findings || []) {
      const rule = RULES_BY_ID[f.ruleId];
      if (!rule) continue;
      if (!byRule.has(f.ruleId)) {
        byRule.set(f.ruleId, { rule, count: 0, occurrences: [] });
      }
      const bucket = byRule.get(f.ruleId);
      bucket.count++;
      bucket.occurrences.push({
        location: `${f.file}:${f.line}`,
        line: f.line,
      });
    }
  }

  const components = [...byRule.values()].map(({ rule, count, occurrences }) => {
    const alg = rule.algorithm;
    const isProtocol = alg.assetType === 'protocol' || alg.primitive === 'protocol';

    const cryptoProperties = isProtocol
      ? {
          assetType: 'protocol',
          protocolProperties: {
            type: alg.protocolType || 'tls',
            version: alg.protocolVersion || '1.3',
          },
        }
      : {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: alg.primitive,
            classicalSecurityLevel: alg.classicalSecurityLevel,
            nistQuantumSecurityLevel: alg.nistQuantumSecurityLevel,
            executionEnvironment: 'software-plain-ram',
          },
        };

    if (alg.oid) {
      cryptoProperties.oid = alg.oid;
    }

    const comp = {
      type: 'cryptographic-asset',
      'bom-ref': `crypto:${rule.id.toLowerCase()}`,
      name: alg.name,
      description: rule.title,
      cryptoProperties,
      properties: [
        { name: 'zerocbom:rule-id', value: rule.id },
        { name: 'zerocbom:tier', value: rule.tier },
        { name: 'zerocbom:category', value: rule.category },
        { name: 'zerocbom:primitive', value: alg.primitive },
        { name: 'zerocbom:nsa-dec2-status', value: TIER_META[rule.tier].nsaStatus },
        { name: 'zerocbom:occurrences-count', value: String(count) },
      ],
    };

    if (!report.numbersOnly && occurrences.length > 0) {
      comp.evidence = {
        occurrences: occurrences.slice(0, 200),
      };
    }
    return comp;
  });

  const bom = {
    $schema: 'https://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: report.scannedAt,
      tools: {
        components: [
          {
            type: 'application',
            name: TOOL_NAME,
            version: TOOL_VERSION,
            hashes: [
              {
                alg: 'SHA-256',
                content: report.toolSha256,
              },
            ],
          },
        ],
      },
      properties: [
        { name: 'zerocbom:zero-egress', value: 'true' },
        { name: 'zerocbom:numbers-only', value: String(Boolean(report.numbersOnly)) },
        { name: 'zerocbom:posture-grade', value: report.postureGrade },
        { name: 'zerocbom:files-scanned', value: String(report.filesScanned) },
        { name: 'zerocbom:suppressed-count', value: String(report.suppressedCount || 0) },
        { name: 'zerocbom:p0-count', value: String(report.countsByTier.P0) },
        { name: 'zerocbom:p1-count', value: String(report.countsByTier.P1) },
        { name: 'zerocbom:p2-count', value: String(report.countsByTier.P2) },
        { name: 'zerocbom:safe-count', value: String(report.countsByTier.SAFE) },
      ],
    },
    components,
  };

  if (!report.numbersOnly && report.targetName) {
    bom.metadata.component = {
      type: 'application',
      name: report.targetName,
    };
  }

  return JSON.stringify(bom, null, 2) + '\n';
}

export function formatReport(report, format) {
  switch (format) {
    case 'json':
      return formatJson(report);
    case 'markdown':
    case 'md':
      return formatMarkdown(report);
    case 'sarif':
      return formatSarif(report);
    case 'cyclonedx':
    case 'cbom':
      return formatCycloneDx(report);
    case 'table':
    default:
      return formatTable(report);
  }
}
