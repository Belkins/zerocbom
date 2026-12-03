#!/usr/bin/env node
/**
 * ZeroCBOM Stdio MCP Server — Zero dependencies, zero network egress.
 *
 * Implements MCP JSON-RPC 2.0 over stdio (supporting both standard newline-delimited
 * JSON-RPC per MCP 2024-11-05 / 2025-03-26 AND Content-Length framed messages).
 *
 * Exposed read-only local tools:
 *   1. scan_repo                 — Local 4-tier NSA Dec 2 PQC scan (supports numbersOnly)
 *   2. explain_finding           — Full NSA Dec 2 rationale & copy-paste fix for a ruleId
 *   3. generate_remediation_plan — Prioritized P0 -> P1 -> P2 ticket/PR plan for a repo
 *   4. export_cyclonedx          — Valid CycloneDX 1.7 CBOM JSON for a local repo
 */

import { formatCycloneDx } from '../src/formatters.mjs';
import { RULES_BY_ID, TIER_META } from '../src/rules.mjs';
import { buildRemediationPlan, scanDirectory, TOOL_NAME, TOOL_VERSION } from '../src/scanner.mjs';

const SUPPORTED_PROTOCOLS = new Set(['2024-11-05', '2025-03-26', '2025-06-18']);
let useContentLengthFraming = false;

const TOOL_DEFINITIONS = [
  {
    name: 'scan_repo',
    description:
      'Scan a local repository or IaC directory with zero network egress for Dec 2 NSA PQC findings (P0 transport HNDL / AWS ALB trap / WireGuard no-PSK / 256-bit ECC & pairing, P1 JWT/cert signing, P2 interim RSA-3072/P-384 stopgaps, SAFE hybrid PQ / AES-256). Set numbersOnly=true to emit aggregate counts with zero paths or code excerpts.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Local directory path to scan.' },
        numbersOnly: {
          type: 'boolean',
          description: 'If true, omit all file paths, code excerpts, and repo names (aggregate counts only).',
          default: false,
        },
        maxFindings: {
          type: 'integer',
          description: 'Optional cap on returned finding rows (0 = unlimited).',
          default: 100,
        },
        includeTests: {
          type: 'boolean',
          description: 'Include test/fixture directories (default false).',
          default: false,
        },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'explain_finding',
    description:
      'Return the full Dec 2, 2026 NSA advisory rationale, CycloneDX algorithm metadata, and copy-paste remediation snippet for a ZeroCBOM ruleId.',
    inputSchema: {
      type: 'object',
      properties: {
        ruleId: {
          type: 'string',
          description: 'ZeroCBOM rule ID (e.g. ZC-P0-AWS-ALB-MISSING-POLICY, ZC-P0-ECC-P256).',
        },
      },
      required: ['ruleId'],
      additionalProperties: false,
    },
  },
  {
    name: 'generate_remediation_plan',
    description:
      'Scan a local repository and produce an ordered P0 -> P1 -> P2 remediation plan grouped by rule with exact file:line targets and copy-paste fix snippets.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Local directory path to scan.' },
        includeTests: {
          type: 'boolean',
          description: 'Include test/fixture directories (default false).',
          default: false,
        },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'export_cyclonedx',
    description:
      'Generate a valid CycloneDX 1.7 CBOM JSON document (cryptographic-asset components with cryptoProperties) for a local directory with zero network egress.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Local directory path to scan.' },
        numbersOnly: {
          type: 'boolean',
          description: 'If true, omit file locations and repo name from the CycloneDX CBOM.',
          default: false,
        },
        includeTests: {
          type: 'boolean',
          description: 'Include test/fixture directories (default false).',
          default: false,
        },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
];

function sendMessage(obj) {
  const json = JSON.stringify(obj);
  if (useContentLengthFraming) {
    const byteLen = Buffer.byteLength(json, 'utf8');
    process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    process.stdout.write(json + '\n');
  }
}

function sendResult(id, result) {
  sendMessage({ jsonrpc: '2.0', id, result });
}

function sendError(id, code, message) {
  sendMessage({ jsonrpc: '2.0', id, error: { code, message } });
}

function callTool(name, args = {}) {
  switch (name) {
    case 'scan_repo': {
      if (!args || typeof args.path !== 'string' || !args.path.trim()) {
        throw new Error('scan_repo requires a non-empty string "path"');
      }
      const report = scanDirectory(args.path, {
        numbersOnly: Boolean(args.numbersOnly),
        maxFindings: typeof args.maxFindings === 'number' ? args.maxFindings : 100,
        includeTests: Boolean(args.includeTests),
      });
      return {
        content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      };
    }

    case 'explain_finding': {
      if (!args || typeof args.ruleId !== 'string' || !args.ruleId.trim()) {
        throw new Error('explain_finding requires a string "ruleId"');
      }
      const rule = RULES_BY_ID[args.ruleId.trim()];
      if (!rule) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `Unknown ruleId "${args.ruleId}". Known IDs: ${Object.keys(RULES_BY_ID).join(', ')}`,
            },
          ],
        };
      }
      const detail = {
        id: rule.id,
        tier: rule.tier,
        tierLabel: TIER_META[rule.tier].label,
        nsaStatus: TIER_META[rule.tier].nsaStatus,
        category: rule.category,
        title: rule.title,
        algorithm: rule.algorithm,
        summary: rule.summary,
        nsaDec2Rationale: rule.nsaDec2Rationale,
        remediation: rule.remediation,
        remediationCode: rule.remediationCode,
      };
      return {
        content: [{ type: 'text', text: JSON.stringify(detail, null, 2) }],
      };
    }

    case 'generate_remediation_plan': {
      if (!args || typeof args.path !== 'string' || !args.path.trim()) {
        throw new Error('generate_remediation_plan requires a non-empty string "path"');
      }
      const report = scanDirectory(args.path, {
        numbersOnly: false,
        includeTests: Boolean(args.includeTests),
      });
      const plan = buildRemediationPlan(report);
      return {
        content: [{ type: 'text', text: JSON.stringify(plan, null, 2) }],
      };
    }

    case 'export_cyclonedx': {
      if (!args || typeof args.path !== 'string' || !args.path.trim()) {
        throw new Error('export_cyclonedx requires a non-empty string "path"');
      }
      const report = scanDirectory(args.path, {
        numbersOnly: Boolean(args.numbersOnly),
        includeTests: Boolean(args.includeTests),
      });
      const cbomText = formatCycloneDx(report);
      return {
        content: [{ type: 'text', text: cbomText }],
      };
    }

    default:
      return null;
  }
}

function handleRequest(msg) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    if (msg && msg.id !== undefined) {
      sendError(msg.id, -32600, 'Invalid Request');
    }
    return;
  }

  const { id, method, params } = msg;

  // Notifications carry no id and expect no response
  if (id === undefined || id === null) {
    return;
  }

  switch (method) {
    case 'initialize': {
      const requested = params?.protocolVersion;
      const protocolVersion =
        typeof requested === 'string' && SUPPORTED_PROTOCOLS.has(requested)
          ? requested
          : '2024-11-05';
      sendResult(id, {
        protocolVersion,
        capabilities: {
          tools: {},
        },
        serverInfo: {
          name: `${TOOL_NAME}-mcp`,
          version: TOOL_VERSION,
        },
      });
      return;
    }

    case 'ping': {
      sendResult(id, {});
      return;
    }

    case 'tools/list': {
      sendResult(id, { tools: TOOL_DEFINITIONS });
      return;
    }

    case 'tools/call': {
      const toolName = params?.name;
      const toolArgs = params?.arguments || {};
      try {
        const res = callTool(toolName, toolArgs);
        if (!res) {
          sendError(id, -32601, `Unknown tool: ${toolName}`);
          return;
        }
        sendResult(id, res);
      } catch (err) {
        sendResult(id, {
          isError: true,
          content: [{ type: 'text', text: `Tool error: ${err.message}` }],
        });
      }
      return;
    }

    default:
      sendError(id, -32601, `Method not found: ${method}`);
  }
}

// Buffered reader supporting both newline-delimited JSON-RPC and Content-Length framing
let buffer = Buffer.alloc(0);

function drainBuffer() {
  while (buffer.length > 0) {
    // Trim leading CR/LF whitespace between newline-delimited messages
    let startIdx = 0;
    while (startIdx < buffer.length && (buffer[startIdx] === 10 || buffer[startIdx] === 13)) {
      startIdx++;
    }
    if (startIdx > 0) {
      buffer = buffer.subarray(startIdx);
    }
    if (buffer.length === 0) return;

    // Detect Content-Length header framing
    const prefix = buffer.subarray(0, Math.min(buffer.length, 32)).toString('ascii');
    if (/^Content-Length:/i.test(prefix)) {
      useContentLengthFraming = true;
      const sepIdx = buffer.indexOf('\r\n\r\n');
      if (sepIdx === -1) return;
      const headerText = buffer.subarray(0, sepIdx).toString('ascii');
      const m = headerText.match(/Content-Length:\s*(\d+)/i);
      if (!m) {
        buffer = buffer.subarray(sepIdx + 4);
        continue;
      }
      const len = Number(m[1]);
      const bodyStart = sepIdx + 4;
      if (buffer.length < bodyStart + len) return;
      const bodyStr = buffer.subarray(bodyStart, bodyStart + len).toString('utf8');
      buffer = buffer.subarray(bodyStart + len);
      try {
        handleRequest(JSON.parse(bodyStr));
      } catch {
        sendError(null, -32700, 'Parse error');
      }
      continue;
    }

    // Standard MCP newline-delimited JSON-RPC
    const nlIdx = buffer.indexOf(10);
    if (nlIdx === -1) return;
    const lineStr = buffer.subarray(0, nlIdx).toString('utf8').trim();
    buffer = buffer.subarray(nlIdx + 1);
    if (!lineStr) continue;
    try {
      handleRequest(JSON.parse(lineStr));
    } catch {
      sendError(null, -32700, 'Parse error');
    }
  }
}

process.stdin.on('data', (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  drainBuffer();
});

process.stdin.on('end', () => {
  if (buffer.length > 0) {
    const rest = buffer.toString('utf8').trim();
    if (rest) {
      try {
        handleRequest(JSON.parse(rest));
      } catch {
        // ignore trailing partial bytes on EOF
      }
    }
  }
});
