#!/usr/bin/env node
/**
 * ZeroCBOM CLI v0.2.0 — Zero-egress local CBOM & Dec 2 NSA PQC scanner.
 * Usage:
 *   zerocbom scan [dir] [--format table|json|markdown|sarif|cyclonedx] [--numbers-only] [--fail-on p0|p1|none] [--out <file>] [--emit-dir <dir>] [--sarif-out <file>] [--cbom-out <file>] [--numbers-only-cbom] [--include-tests]
 *   zerocbom rules [--format table|json]
 *   zerocbom version
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  formatCycloneDx,
  formatJson,
  formatMarkdown,
  formatReport,
  formatSarif,
  formatTable,
} from '../src/formatters.mjs';
import { RULES, TIER_META } from '../src/rules.mjs';
import {
  getToolSha256,
  scanDirectory,
  TOOL_NAME,
  TOOL_VERSION,
  toNumbersOnlyReport,
} from '../src/scanner.mjs';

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
  --emit-dir <dir>     Single-pass bundle: write cbom.json, results.sarif, report.md, table.txt, and summary.json from ONE scan
  --sarif-out <file>   Override SARIF output path when using --emit-dir
  --cbom-out <file>    Override CycloneDX 1.7 output path when using --emit-dir
  --numbers-only-cbom  Emit leak-free --numbers-only CycloneDX CBOM in --emit-dir mode
  --include-tests      Include test/fixture directories in scan (excluded by default)
  --max-findings <n>   Cap returned finding rows in non-numbers-only output
  --quiet              Suppress stdout table summary in --emit-dir mode

Examples:
  zerocbom scan .
  zerocbom scan . --numbers-only --format json
  zerocbom scan . --format cyclonedx --out cbom.json
  zerocbom scan . --emit-dir ./cbom-artifacts --fail-on p0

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
    numbersOnlyCbom: false,
    failOn: 'none',
    out: '',
    emitDir: '',
    sarifOut: '',
    cbomOut: '',
    includeTests: false,
    maxFindings: 0,
    quiet: false,
    help: false,
  };

  const nextVal = (i, flagName) => {
    const v = argv[i + 1];
    if (!v) throw new Error(`${flagName} requires a value`);
    return v;
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      flags.help = true;
    } else if (arg === '-v' || arg === '--version') {
      positionals.push('version');
    } else if (arg === '--numbers-only') {
      flags.numbersOnly = true;
    } else if (arg === '--numbers-only-cbom') {
      flags.numbersOnlyCbom = true;
    } else if (arg === '--include-tests') {
      flags.includeTests = true;
    } else if (arg === '--quiet' || arg === '-q') {
      flags.quiet = true;
    } else if (arg === '--format' || arg === '-f') {
      flags.format = nextVal(i++, '--format').toLowerCase();
    } else if (arg.startsWith('--format=')) {
      flags.format = arg.slice('--format='.length).toLowerCase();
    } else if (arg === '--fail-on') {
      flags.failOn = nextVal(i++, '--fail-on').toLowerCase();
    } else if (arg.startsWith('--fail-on=')) {
      flags.failOn = arg.slice('--fail-on='.length).toLowerCase();
    } else if (arg === '--out' || arg === '-o') {
      flags.out = nextVal(i++, '--out');
    } else if (arg.startsWith('--out=')) {
      flags.out = arg.slice('--out='.length);
    } else if (arg === '--emit-dir') {
      flags.emitDir = nextVal(i++, '--emit-dir');
    } else if (arg.startsWith('--emit-dir=')) {
      flags.emitDir = arg.slice('--emit-dir='.length);
    } else if (arg === '--sarif-out') {
      flags.sarifOut = nextVal(i++, '--sarif-out');
    } else if (arg.startsWith('--sarif-out=')) {
      flags.sarifOut = arg.slice('--sarif-out='.length);
    } else if (arg === '--cbom-out') {
      flags.cbomOut = nextVal(i++, '--cbom-out');
    } else if (arg.startsWith('--cbom-out=')) {
      flags.cbomOut = arg.slice('--cbom-out='.length);
    } else if (arg === '--max-findings') {
      const v = Number(nextVal(i++, '--max-findings'));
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

function writeOutputFile(filePath, content) {
  const abs = resolve(filePath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content, 'utf8');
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
  const lines = [`ZeroCBOM v${TOOL_VERSION} — ${RULES.length} Dec 2 NSA PQC & Runtime Ceiling Rules`, '='.repeat(74)];
  for (const tier of ['P0', 'P1', 'P2', 'SAFE']) {
    lines.push(`\n${TIER_META[tier].label}`);
    lines.push('-'.repeat(74));
    for (const r of RULES.filter((x) => x.tier === tier)) {
      lines.push(`  ${r.id.padEnd(36)} ${r.title}`);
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
    process.stdout.write(`${TOOL_NAME} v${TOOL_VERSION} (zero-egress · core sha256: ${getToolSha256()})\n`);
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
    process.stderr.write(`Error: invalid --fail-on "${flags.failOn}". Expected one of: p0, p1, none.\n`);
    process.exit(2);
  }
  if (flags.numbersOnly && flags.format === 'sarif' && !flags.emitDir) {
    process.stderr.write(
      'Error: --numbers-only cannot be combined with --format sarif (SARIF requires file locations). Use json, cyclonedx, markdown, or table.\n',
    );
    process.exit(2);
  }

  const targetDir = positionals[1] || '.';

  // Single-pass multi-artifact emit mode (used by CI & GitHub Action)
  if (flags.emitDir) {
    let report;
    try {
      report = scanDirectory(targetDir, {
        includeTests: flags.includeTests,
        numbersOnly: false,
        maxFindings: flags.maxFindings,
      });
    } catch (err) {
      process.stderr.write(`Error: ${err.message}\n`);
      process.exit(2);
    }

    const outDir = resolve(flags.emitDir);
    mkdirSync(outDir, { recursive: true });

    const numbersReport = toNumbersOnlyReport(report);
    const tableOut = formatTable(report);
    const mdOut = formatMarkdown(flags.numbersOnly ? numbersReport : report);
    const sarifOut = formatSarif(report);
    const cbomOut = formatCycloneDx(flags.numbersOnly || flags.numbersOnlyCbom ? numbersReport : report);
    const summaryOut = formatJson(numbersReport);

    writeOutputFile(join(outDir, 'table.txt'), tableOut);
    writeOutputFile(join(outDir, 'report.md'), mdOut);
    writeOutputFile(join(outDir, 'summary.json'), summaryOut);
    writeOutputFile(flags.sarifOut || join(outDir, 'results.sarif'), sarifOut);
    writeOutputFile(flags.cbomOut || join(outDir, 'cbom.json'), cbomOut);

    if (!flags.quiet) {
      process.stdout.write(tableOut);
    }

    if (flags.failOn === 'p0' && report.countsByTier.P0 > 0) {
      process.exit(1);
    }
    if (flags.failOn === 'p1' && (report.countsByTier.P0 > 0 || report.countsByTier.P1 > 0)) {
      process.exit(1);
    }
    process.exit(0);
  }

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
    writeOutputFile(flags.out, rendered);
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
