/**
 * ZeroCBOM Local Filesystem Scanner — Strictly Zero-Egress.
 *
 * Uses ONLY Node.js built-in fs, path, crypto, and url modules.
 * Zero network imports, zero telemetry, zero outbound sockets.
 */

import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isRuleSuppressed,
  isSupportedFile,
  preprocessFileLines,
  redactLineExcerpt,
  RULES,
  RULES_BY_ID,
  runStructuralDetectors,
  TIER_ORDER,
} from './rules.mjs';

export const TOOL_NAME = 'zerocbom';
export const TOOL_VERSION = '0.2.0';
export const SCHEMA_VERSION = '1.1.0';

const DEFAULT_SKIP_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  'dist',
  'build',
  'out',
  '.next',
  '.astro',
  '.nuxt',
  '.svelte-kit',
  'vendor',
  'target',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.terraform',
  '.cache',
]);

const SKIP_FILENAMES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
  'go.sum',
  'cargo.lock',
  'poetry.lock',
  'composer.lock',
  'gemfile.lock',
  'tsconfig.tsbuildinfo',
]);

function isGeneratedOutputOrDataJson(relPath, baseName, ext, sizeBytes) {
  const lowerBase = baseName.toLowerCase();
  if (lowerBase.endsWith('.sarif') || lowerBase.startsWith('cbom')) return true;
  // Skip large static JSON data snapshots (e.g. data/*.json > 64KB) unless they are IaC configs
  if (ext === '.json' && sizeBytes > 64 * 1024 && /(?:^|\/)(?:data|datasets|snapshots)\//i.test(relPath)) {
    return true;
  }
  return false;
}

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB cap per file

let cachedToolSha256 = null;

/**
 * Computes a deterministic SHA-256 hash of ZeroCBOM's own core source files so
 * numbers-only reports carry a verifiable audit fingerprint.
 */
export function getToolSha256() {
  if (cachedToolSha256) return cachedToolSha256;
  const dir = fileURLToPath(new URL('.', import.meta.url));
  const h = createHash('sha256');
  for (const f of ['rules.mjs', 'scanner.mjs', 'formatters.mjs']) {
    try {
      h.update(f + '\n');
      h.update(readFileSync(join(dir, f)));
    } catch {
      // ignore if invoked before all files exist
    }
  }
  cachedToolSha256 = h.digest('hex');
  return cachedToolSha256;
}

function isProbablyBinary(buf) {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function isTestFilePath(relPath) {
  const lower = relPath.toLowerCase();
  return (
    /(?:^|\/)(?:tests?|__tests__|fixtures?|spec|mocks?)\//.test(lower) ||
    /(?:\.|_)(?:test|spec)\.[a-z0-9]+$/.test(lower)
  );
}

function walkFiles(rootDir, currentDir, opts, outFiles, stats) {
  let entries;
  try {
    entries = readdirSync(currentDir, { withFileTypes: true });
  } catch {
    stats.skippedUnreadable++;
    return;
  }

  for (const entry of entries) {
    const fullPath = join(currentDir, entry.name);
    if (entry.isSymbolicLink()) continue;

    if (entry.isDirectory()) {
      if (DEFAULT_SKIP_DIRS.has(entry.name)) continue;
      walkFiles(rootDir, fullPath, opts, outFiles, stats);
      continue;
    }

    if (!entry.isFile()) continue;

    const lowerName = entry.name.toLowerCase();
    if (SKIP_FILENAMES.has(lowerName)) continue;

    const relPath = relative(rootDir, fullPath).split('\\').join('/');
    if (!opts.includeTests && isTestFilePath(relPath)) {
      stats.skippedTests++;
      continue;
    }

    const ext = extname(lowerName);
    if (!isSupportedFile(relPath, entry.name, ext)) continue;

    let st;
    try {
      st = statSync(fullPath);
    } catch {
      stats.skippedUnreadable++;
      continue;
    }
    if (st.size === 0 || st.size > MAX_FILE_BYTES) {
      stats.skippedLargeOrEmpty++;
      continue;
    }
    if (isGeneratedOutputOrDataJson(relPath, entry.name, ext, st.size)) {
      stats.skippedLargeOrEmpty++;
      continue;
    }

    outFiles.push({ fullPath, relPath, baseName: entry.name, ext });
  }
}

function computePostureGrade(countsByTier) {
  if (countsByTier.P0 > 0) return countsByTier.P0 >= 5 ? 'D' : 'C';
  if (countsByTier.P1 > 0) return 'B';
  if (countsByTier.SAFE > 0) return 'A';
  if (countsByTier.P2 > 0) return 'A-';
  return 'N/A';
}

/**
 * Projects any full scan report into a strictly leak-free numbers-only report
 * (zero paths, zero snippets, zero repo names) without re-scanning the filesystem.
 */
export function toNumbersOnlyReport(report) {
  return {
    schemaVersion: report.schemaVersion,
    tool: report.tool,
    toolVersion: report.toolVersion,
    toolSha256: report.toolSha256,
    scannedAt: report.scannedAt,
    zeroEgress: true,
    numbersOnly: true,
    postureGrade: report.postureGrade,
    filesScanned: report.filesScanned,
    totalFindings: report.totalFindings,
    suppressedCount: report.suppressedCount || 0,
    countsByTier: { ...report.countsByTier },
    countsByCategory: { ...report.countsByCategory },
    countsByRuleId: { ...report.countsByRuleId },
    countsByAlgorithm: { ...report.countsByAlgorithm },
  };
}

/**
 * Scans a local repository or directory for cryptographic assets & Dec 2 NSA PQC findings.
 *
 * @param {string} targetDir - Local directory path
 * @param {{ includeTests?: boolean, numbersOnly?: boolean, maxFindings?: number }} [options]
 */
export function scanDirectory(targetDir, options = {}) {
  const rootDir = resolve(targetDir);
  let rootStat;
  try {
    rootStat = statSync(rootDir);
  } catch {
    throw new Error(`Target path not found: ${targetDir}`);
  }
  if (!rootStat.isDirectory()) {
    throw new Error(`Target path is not a directory: ${targetDir}`);
  }

  const opts = {
    includeTests: Boolean(options.includeTests),
    numbersOnly: Boolean(options.numbersOnly),
    maxFindings: typeof options.maxFindings === 'number' && options.maxFindings > 0 ? options.maxFindings : 0,
  };

  const files = [];
  const walkStats = {
    skippedTests: 0,
    skippedLargeOrEmpty: 0,
    skippedBinary: 0,
    skippedUnreadable: 0,
  };

  walkFiles(rootDir, rootDir, opts, files, walkStats);
  files.sort((a, b) => a.relPath.localeCompare(b.relPath));

  const lineRules = RULES.filter((r) => r.mode === 'line');
  const findings = [];
  let filesScanned = 0;
  let suppressedCount = 0;

  for (const f of files) {
    let rawBuf;
    try {
      rawBuf = readFileSync(f.fullPath);
    } catch {
      walkStats.skippedUnreadable++;
      continue;
    }
    if (isProbablyBinary(rawBuf)) {
      walkStats.skippedBinary++;
      continue;
    }
    filesScanned++;
    const content = rawBuf.toString('utf8');
    const processedLines = preprocessFileLines(content, f.ext, f.baseName);

    // Avoid duplicate findings on the exact same (file, line, ruleId)
    const seen = new Set();
    const recordFinding = (ruleId, lineNum, excerpt) => {
      const lineInfo = processedLines[lineNum - 1];
      if (lineInfo && isRuleSuppressed(lineInfo.suppressed, ruleId)) {
        suppressedCount++;
        return;
      }
      const key = `${ruleId}:${lineNum}`;
      if (seen.has(key)) return;
      seen.add(key);
      const rule = RULES_BY_ID[ruleId];
      if (!rule) return;
      findings.push({
        ruleId: rule.id,
        tier: rule.tier,
        category: rule.category,
        title: rule.title,
        algorithm: rule.algorithm,
        file: f.relPath,
        line: lineNum,
        excerpt,
        remediation: rule.remediation,
        remediationCode: rule.remediationCode,
      });
    };

    // 1. Structural block detectors (comment-stripped + ignore-aware)
    const structuralHits = runStructuralDetectors(f.relPath, f.baseName, f.ext, content, processedLines);
    for (const hit of structuralHits) {
      recordFinding(hit.ruleId, hit.line, hit.excerpt);
    }

    // 2. Line-level detectors (skipping comments, block comments, and zerocbom-ignore lines)
    for (let i = 0; i < processedLines.length; i++) {
      const lineInfo = processedLines[i];
      if (lineInfo.isCommentOrEmpty) continue;

      for (const rule of lineRules) {
        if (rule.exts && !rule.exts.has(f.ext)) {
          const lb = f.baseName.toLowerCase();
          const isExtensionlessConfig =
            f.ext === '' &&
            (lb.startsWith('sshd_config') ||
              lb.startsWith('ssh_config') ||
              lb.startsWith('caddyfile') ||
              lb.startsWith('dockerfile'));
          const allowProxyBase =
            rule.category === 'transport-tls' &&
            (lb.startsWith('caddyfile') || lb.startsWith('nginx'));
          if (!allowProxyBase && !(isExtensionlessConfig && rule.exts.has('.conf'))) continue;
        }
        if (rule.match(lineInfo.code, f.relPath)) {
          recordFinding(rule.id, lineInfo.lineNum, redactLineExcerpt(lineInfo.raw));
        }
      }
    }
  }

  findings.sort((a, b) => {
    const td = TIER_ORDER[a.tier] - TIER_ORDER[b.tier];
    if (td !== 0) return td;
    const fd = a.file.localeCompare(b.file);
    if (fd !== 0) return fd;
    return a.line - b.line;
  });

  const countsByTier = { P0: 0, P1: 0, P2: 0, SAFE: 0 };
  const countsByCategory = {};
  const countsByRuleId = {};
  const countsByAlgorithm = {};

  for (const item of findings) {
    countsByTier[item.tier] = (countsByTier[item.tier] || 0) + 1;
    countsByCategory[item.category] = (countsByCategory[item.category] || 0) + 1;
    countsByRuleId[item.ruleId] = (countsByRuleId[item.ruleId] || 0) + 1;
    const algName = item.algorithm?.name || item.ruleId;
    countsByAlgorithm[algName] = (countsByAlgorithm[algName] || 0) + 1;
  }

  const postureGrade = computePostureGrade(countsByTier);
  const scannedAt = new Date().toISOString();
  const toolSha256 = getToolSha256();

  const fullReport = {
    schemaVersion: SCHEMA_VERSION,
    tool: TOOL_NAME,
    toolVersion: TOOL_VERSION,
    toolSha256,
    scannedAt,
    zeroEgress: true,
    numbersOnly: false,
    targetName: basename(rootDir),
    postureGrade,
    filesScanned,
    suppressedCount,
    walkStats,
    totalFindings: findings.length,
    truncated: false,
    countsByTier,
    countsByCategory,
    countsByRuleId,
    countsByAlgorithm,
    findings,
  };

  // Strictly numbers-only payload: ZERO paths, ZERO excerpts, ZERO repo names!
  if (opts.numbersOnly) {
    return toNumbersOnlyReport(fullReport);
  }

  const truncated = opts.maxFindings > 0 && findings.length > opts.maxFindings;
  if (truncated) {
    fullReport.truncated = true;
    fullReport.findings = findings.slice(0, opts.maxFindings);
  }
  return fullReport;
}

/**
 * Generates an ordered, copy-paste remediation plan grouped by priority tier (P0 -> P1 -> P2).
 */
export function buildRemediationPlan(report) {
  const byRule = new Map();
  const items = report.findings || [];

  for (const f of items) {
    if (f.tier === 'SAFE') continue;
    if (!byRule.has(f.ruleId)) {
      const rule = RULES_BY_ID[f.ruleId];
      byRule.set(f.ruleId, {
        ruleId: f.ruleId,
        tier: f.tier,
        category: f.category,
        title: rule?.title || f.title,
        nsaDec2Rationale: rule?.nsaDec2Rationale || '',
        remediation: rule?.remediation || f.remediation,
        remediationCode: rule?.remediationCode || f.remediationCode,
        occurrences: [],
      });
    }
    byRule.get(f.ruleId).occurrences.push({ file: f.file, line: f.line, excerpt: f.excerpt });
  }

  const steps = [...byRule.values()].sort(
    (a, b) => TIER_ORDER[a.tier] - TIER_ORDER[b.tier] || b.occurrences.length - a.occurrences.length,
  );

  return {
    schemaVersion: SCHEMA_VERSION,
    tool: TOOL_NAME,
    toolVersion: TOOL_VERSION,
    zeroEgress: true,
    postureGrade: report.postureGrade,
    countsByTier: report.countsByTier,
    totalActionableSteps: steps.length,
    steps,
    externalProbeHint:
      'After deploying TLS/SSH config fixes, verify live external handshake negotiation (X25519MLKEM768 & leaf cert curve) at https://pqcheck.vercel.app',
  };
}
