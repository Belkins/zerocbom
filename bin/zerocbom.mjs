#!/usr/bin/env node
/**
 * ZeroCBOM CLI — Zero-egress local CBOM & Dec 2 NSA PQC scanner.
 * Usage:
 *   zerocbom scan [dir] [--format table|json|markdown|sarif|cyclonedx] [--numbers-only] [--fail-on p0|p1|none] [--out <file>] [--include-tests]
 *   zerocbom rules [--format table|json]
 *   zerocbom version
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { formatReport } from '../src/formatters.mjs';
import { RULES, TIER_META } from '../src/rules.mjs';
import { getToolSha256, scanDirectory, TOOL_NAME, TOOL_VERSION } from '../src/scanner.mjs';

const VALID_FORMATS = new Set(['table', 'json', 'markdown', 'md', 'sarif', 'cyclonedx', 'cbom']);
const VALID_FAIL_ON = new Set(['p0', 'p1', 'none']);

function printHelp() {
  process.stdout.write(`ZeroCBOM v${TOOL_VERSION} — Zero-egress local CBOM & Dec 2 NSA PQC scanner

Usage:
  zerocbom scan [dir] [options]    Scan a local repository or IaC directory (default dir: .)
  zerocbom rules [--format json]   List all 4-tier Dec 2 NSA PQC rules
  zerocbom version                 Print version and SHA-256 core integrity hash
  zerocbom --help                  Show this help message

Scan options:
  --format <fmt>       Output format: table (default) | json | markdown | sarif | cyclonedx
  --numbers-only       Emit aggregate tier/algorithm counts ONLY (zero paths, snippets, or repo names)
  --fail-on <level>    Exit 1 on findings at or above: p0 | p1 | none (default: none)
  --out <file>         Write output to file instead of stdout
  --include-tests      Include test/fixture directories in scan (excluded by default)
  --max-findings <n>   Cap returned finding rows in non-numbers-only output

Examples:
  zerocbom scan .
  zerocbom scan . --numbers-only --format json
  zerocbom scan . --format cyclonedx --out cbom.json
  zerocbom scan . --format sarif --out zerocbom.sarif --fail-on p0

MCP server for Claude Code / Antigravity / Codex:
  zerocbom-mcp

Companion external TLS 1.3 (X25519MLKEM768) & SSH grader:
  https://pqcheck.vercel.app
`);
}

function parseArgs(argv) {
  const positionals = [];
  const flags = {
    format: 'table',
    numbersOnly: false,
    failOn: 'none',
    out: '',
    includeTests: false,
    maxFindings: 0,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      flags.help = true;
    } else if (arg === '-v' || arg === '--version') {
      positionals.push('version');
    } else if (arg === '--numbers-only') {
      flags.numbersOnly = true;
    } else if (arg === '--include-tests') {
      flags.includeTests = true;
    } else if (arg === '--format' || arg === '-f') {
      const v = argv[++i];
      if (!v) throw new Error('--format requires a value');
      flags.format = v.toLowerCase();
    } else if (arg.startsWith('--format=')) {
      flags.format = arg.slice('--format='.length).toLowerCase();
    } else if (arg === '--fail-on') {
      const v = argv[++i];
      if (!v) throw new Error('--fail-on requires a value (p0 | p1 | none)');
      flags.failOn = v.toLowerCase();
    } else if (arg.startsWith('--fail-on=')) {
      flags.failOn = arg.slice('--fail-on='.length).toLowerCase();
    } else if (arg === '--out' || arg === '-o') {
      const v = argv[++i];
      if (!v) throw new Error('--out requires a file path');
      flags.out = v;
    } else if (arg.startsWith('--out=')) {
      flags.out = arg.slice('--out='.length);
    } else if (arg === '--max-findings') {
      const v = Number(argv[++i]);
      if (!Number.isInteger(v) || v < 0) throw new Error('--max-findings requires a non-negative integer');
      flags.maxFindings = v;
    } else if (arg.startsWith('--')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, flags };
}

function runRules(format) {
  if (format === 'json') {
    const payload = RULES.map((r) => ({
      id: r.id,
      tier: r.tier,
      category: r.category,
      title: r.title,
      algorithm: r.algorithm,
      summary: r.summary,
      nsaDec2Rationale: r.nsaDec2Rationale,
      remediation: r.remediation,
    }));
    process.stdout.write(JSON.stringify({ tool: TOOL_NAME, version: TOOL_VERSION, rules: payload }, null, 2) + '\n');
    return;
  }
  const lines = [`ZeroCBOM v${TOOL_VERSION} — ${RULES.length} Dec 2 NSA PQC Rules`, '='.repeat(74)];
  for (const tier of ['P0', 'P1', 'P2', 'SAFE']) {
    lines.push(`\n${TIER_META[tier].label}`);
    lines.push('-'.repeat(74));
    for (const r of RULES.filter((x) => x.tier === tier)) {
      lines.push(`  ${r.id.padEnd(32)} ${r.title}`);
    }
  }
  process.stdout.write(lines.join('\n') + '\n');
}

function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(2);
  }

  const { positionals, flags } = parsed;
  const cmd = positionals[0] || (flags.help ? 'help' : 'help');

  if (flags.help || cmd === 'help') {
    printHelp();
    process.exit(0);
  }

  if (cmd === 'version') {
    process.stdout.write(
      `${TOOL_NAME} v${TOOL_VERSION} (zero-egress · core sha256: ${getToolSha256()})\n`,
    );
    process.exit(0);
  }

  if (cmd === 'rules') {
    runRules(flags.format);
    process.exit(0);
  }

  if (cmd !== 'scan') {
    process.stderr.write(`Error: unknown command "${cmd}". Run "zerocbom --help" for usage.\n`);
    process.exit(2);
  }

  if (!VALID_FORMATS.has(flags.format)) {
    process.stderr.write(
      `Error: invalid --format "${flags.format}". Expected one of: table, json, markdown, sarif, cyclonedx.\n`,
    );
    process.exit(2);
  }
  if (!VALID_FAIL_ON.has(flags.failOn)) {
    process.stderr.write(
      `Error: invalid --fail-on "${flags.failOn}". Expected one of: p0, p1, none.\n`,
    );
    process.exit(2);
  }
  if (flags.numbersOnly && flags.format === 'sarif') {
    process.stderr.write(
      `Error: --numbers-only cannot be combined with --format sarif (SARIF requires file locations). Use json, cyclonedx, markdown, or table.\n`,
    );
    process.exit(2);
  }

  const targetDir = positionals[1] || '.';
  let report;
  try {
    report = scanDirectory(targetDir, {
      includeTests: flags.includeTests,
      numbersOnly: flags.numbersOnly,
      maxFindings: flags.maxFindings,
    });
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(2);
  }

  const rendered = formatReport(report, flags.format);
  if (flags.out) {
    const outPath = resolve(flags.out);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, rendered, 'utf8');
  } else {
    process.stdout.write(rendered);
  }

  if (flags.failOn === 'p0' && report.countsByTier.P0 > 0) {
    process.exit(1);
  }
  if (flags.failOn === 'p1' && (report.countsByTier.P0 > 0 || report.countsByTier.P1 > 0)) {
    process.exit(1);
  }
  process.exit(0);
}

main();
