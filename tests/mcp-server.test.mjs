import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const MCP_BIN = join(ROOT, 'bin', 'zerocbom-mcp.mjs');
const FIXTURES = join(ROOT, 'tests', 'fixtures');

/**
 * Drives bin/zerocbom-mcp.mjs as a real child process over stdio newline-delimited JSON-RPC 2.0.
 */
function runMcpSession(requests) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, [MCP_BIN], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', rejectPromise);
    child.on('close', (code) => {
      try {
        const lines = stdout
          .split('\n')
          .map((l) => l.trim())
          .filter(Boolean)
          .map((l) => JSON.parse(l));
        resolvePromise({ code, responses: lines, stderr });
      } catch (err) {
        rejectPromise(new Error(`Failed to parse MCP stdout (${err.message}): ${stdout}\nSTDERR: ${stderr}`));
      }
    });

    for (const req of requests) {
      child.stdin.write(JSON.stringify(req) + '\n');
    }
    child.stdin.end();
  });
}

test('MCP stdio server handles initialize, tools/list, and all 4 tools end-to-end', async () => {
  const { code, responses, stderr } = await runMcpSession([
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'zerocbom-test', version: '1.0.0' },
      },
    },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'scan_repo',
        arguments: { path: FIXTURES, includeTests: true, numbersOnly: true },
      },
    },
    {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'explain_finding',
        arguments: { ruleId: 'ZC-P0-AWS-ALB-MISSING-POLICY' },
      },
    },
    {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'generate_remediation_plan',
        arguments: { path: FIXTURES, includeTests: true },
      },
    },
    {
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: {
        name: 'export_cyclonedx',
        arguments: { path: FIXTURES, includeTests: true, numbersOnly: false },
      },
    },
  ]);

  assert.equal(code, 0, `MCP exited with ${code}, stderr=${stderr}`);
  assert.equal(stderr, '', 'MCP stdio server must emit zero stderr noise');
  assert.equal(responses.length, 6, 'notifications/initialized produces no response; 6 requests -> 6 responses');

  // 1. initialize
  const initRes = responses.find((r) => r.id === 1);
  assert.equal(initRes.result.protocolVersion, '2025-03-26');
  assert.equal(initRes.result.serverInfo.name, 'zerocbom-mcp');

  // 2. tools/list
  const listRes = responses.find((r) => r.id === 2);
  const toolNames = listRes.result.tools.map((t) => t.name).sort();
  assert.deepEqual(toolNames, [
    'explain_finding',
    'export_cyclonedx',
    'generate_remediation_plan',
    'scan_repo',
  ]);

  // 3. scan_repo (numbersOnly=true)
  const scanRes = responses.find((r) => r.id === 3);
  const scanPayload = JSON.parse(scanRes.result.content[0].text);
  assert.equal(scanPayload.numbersOnly, true);
  assert.equal(scanPayload.zeroEgress, true);
  assert.equal(scanPayload.findings, undefined);
  assert.ok(scanPayload.countsByTier.P0 > 0);

  // 4. explain_finding
  const explainRes = responses.find((r) => r.id === 4);
  const explainPayload = JSON.parse(explainRes.result.content[0].text);
  assert.equal(explainPayload.id, 'ZC-P0-AWS-ALB-MISSING-POLICY');
  assert.ok(explainPayload.remediationCode.includes('ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09'));

  // 5. generate_remediation_plan
  const planRes = responses.find((r) => r.id === 5);
  const planPayload = JSON.parse(planRes.result.content[0].text);
  assert.ok(planPayload.totalActionableSteps >= 10);
  assert.equal(planPayload.steps[0].tier, 'P0');

  // 6. export_cyclonedx
  const cdxRes = responses.find((r) => r.id === 6);
  const cdxPayload = JSON.parse(cdxRes.result.content[0].text);
  assert.equal(cdxPayload.bomFormat, 'CycloneDX');
  assert.equal(cdxPayload.specVersion, '1.7');
  assert.ok(cdxPayload.components.length >= 12);
});
