# ZeroCBOM (v0.2.0)

**Zero-egress, zero-dependency local Cryptographic Bill of Materials (CBOM) scanner, CycloneDX 1.7 & SARIF 2.1.0 generator, single-pass GitHub Action, and stdio MCP server tuned to the December 2, 2026 NSA Post-Quantum Cryptography advisory.**

- **Zero npm dependencies.** Pure Node.js (`>=20`) ESM stdlib only (`node:fs`, `node:path`, `node:crypto`). Auditable in five minutes — built for post-`CVE-2026-33634` supply-chain paranoia.
- **Zero network egress.** Zero imports of `http`, `https`, `net`, `tls`, `dns`, `fetch`, or `child_process` anywhere in the scanner or MCP runtime (enforced by automated unit tests). Your source code never leaves your laptop or CI runner.
- **Tuned to the Dec 2, 2026 NSA 256-bit ECC inversion + Runtime Ceilings.** Catches AWS ALB Terraform & CloudFormation `ssl_policy` traps, GCP/Azure/Envoy/Istio legacy TLS policies, `go.mod` `< 1.24` Go runtime ceilings, `Dockerfile` OpenSSL `< 3.5` ceilings (which crash NGINX PQ configs with `NGX_LOG_EMERG`), WireGuard `[Peer]` missing `PresharedKey`, key-order-independent `cert-manager` ECDSA-256 specs, and explicit `P-256`/`Ed25519`/`X25519`/`BLS12-381`.
- **Clean signal, zero comment noise.** Strips `#`, `//`, and `/* ... */` comments across code and IaC files and supports inline or next-line `zerocbom-ignore` (or `zerocbom-ignore: RULE-ID`) suppression pragmas for intentional test vectors or classical fallback constants.
- **Accurate CycloneDX 1.7 primitives.** Separates `assetType: "algorithm"` (`kem`, `signature`, `key-agree`, `ae`, `hash`, `other`) from `assetType: "protocol"` (TLS/ALB/SSH/WireGuard/runtime configs).
- **Built for AI coding agents.** Ships a native local stdio MCP server (`zerocbom-mcp`) and an Official MCP Registry manifest (`server.json`) so Claude Code, Codex, Antigravity, or Cursor can inspect your repo's CBOM and author scoped remediation PRs locally.

> **Companion live external prober:** ZeroCBOM audits what lives inside your repositories and IaC. To verify live external TLS 1.3 (`X25519MLKEM768` / RFC 10024), leaf cert curves, and SSH `KEXINIT` negotiation on your production endpoints, run **[PQCheck](https://pqcheck.vladyslavpodoliako.com)**.

---

## Why 4 Tiers (Instead of a 400-Line JSON Dump)

| Tier | What ZeroCBOM Catches | Why It Matters After Dec 2, 2026 |
| :--- | :--- | :--- |
| **P0 — Immediate** | AWS ALB/CloudFormation HTTPS listeners omitting `ssl_policy` / `SslPolicy` (silently defaults to `ELBSecurityPolicy-2016-08`!) or using non-PQ policies; NGINX/Envoy/Istio/Caddy classical curves; TLS `<1.3`; GCP `google_compute_ssl_policy` & Azure `min_tls_version` legacy policies; `go.mod` `< 1.24` & `Dockerfile` OpenSSL `< 3.5` runtime ceilings; WireGuard `[Peer]` blocks missing `PresharedKey`; OpenSSH classical `KexAlgorithms` & draft `@openssh.com` keys; explicit `P-256`, `Ed25519`, `X25519`, pairing curves (`BLS12-381`, `BN254`); weak legacy (`RSA-1024`, `3DES`, `RC4`) | Closes Harvest-Now-Decrypt-Later (HNDL) transport risk immediately, prevents OpenSSL `< 3.5` deploy crashes, and flags the exact 256-bit elliptic-curve & pairing families listed in the Dec 2 NSA inventory. |
| **P1 — Short-Term Auth/Signing** | JWT/OIDC `ES256` & `EdDSA` signing configs; Kubernetes `cert-manager` ECDSA-256 issuers (any YAML key order) | Plans staged dual-key JWKS & ACME rotations without breaking live user sessions. |
| **P2 — NSA Interim Stopgaps** | `RSA 3072` / `RSA 4096`, `ECDSA P-384` (`ES384`), `ECDSA P-521` (`ES512`) | **Explicit anti-mistake guardrail:** Do **NOT** panic-swap RSA-3072 or P-384 into bare `Ed25519`. Keep as interim stopgaps while scheduling FIPS 204 (`ML-DSA`) migration before NIST's 2030/2035 deadlines. |
| **SAFE — Anti-Panic Filter** | FIPS 203 KEMs (`X25519MLKEM768`, `SecP256r1MLKEM768`, `ML-KEM`, `mlkem768x25519-sha256`), FIPS 204/205 Signatures (`ML-DSA`, `SLH-DSA`, `ssh-mldsa44-ed25519`), PQ Cloud Policies (`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, `TLSv1.3_2025`), 256-bit AEAD (`AES-256-GCM`, `ChaCha20-Poly1305`), and full `SHA-256`/`SHA-384`/`SHA-512` | Confirms real PQ upgrades with accurate CycloneDX 1.7 primitives (`kem`, `signature`, `protocol`, `ae`, `hash`) and separates safe primitives from unrelated academic noise. |

---

## 1-Command Local Scan

```bash
# Install globally via Homebrew (macOS / Linux)
brew install Belkins/tap/zerocbom
zerocbom scan /path/to/your-repo

# Or clone and run directly with zero npm install required
node bin/zerocbom.mjs scan /path/to/your-repo

# Single-pass multi-artifact emit (writes table.txt, report.md, results.sarif, cbom.json, summary.json from ONE scan)
node bin/zerocbom.mjs scan /path/to/your-repo --emit-dir ./cbom-out --fail-on p0

# Numbers-only mode: aggregate tier/algorithm counts ONLY (zero paths, zero snippets, zero repo names)
node bin/zerocbom.mjs scan /path/to/your-repo --numbers-only --format json

# Export valid CycloneDX 1.7 CBOM JSON
node bin/zerocbom.mjs scan /path/to/your-repo --format cyclonedx --out cbom-cyclonedx-1.7.json

# Export valid SARIF 2.1.0 for GitHub Code Scanning and fail CI on P0 findings
node bin/zerocbom.mjs scan /path/to/your-repo --format sarif --out zerocbom.sarif --fail-on p0

# List all rules & inspect core SHA-256 integrity hash
node bin/zerocbom.mjs rules
node bin/zerocbom.mjs version
```

---

## Suppressing Intentional Classical Constants (`zerocbom-ignore`)

Comments (`#`, `//`, `/* ... */`) are skipped automatically. For real code lines that intentionally reference classical curves (for example, a TLS probe classifying legacy peer curves or a compatibility test vector), place `zerocbom-ignore` (or a scoped `zerocbom-ignore: RULE-ID`) on the same line or the comment line immediately above:

```go
// zerocbom-ignore: ZC-P0-ECC-X25519
classicalCurves := []tls.CurveID{tls.X25519}
```

```hcl
# zerocbom-ignore
ssl_policy = "ELBSecurityPolicy-2016-08"
```

---

## `--numbers-only` Zero-Egress Guarantee

Need to share your PQC migration posture with a security auditor, board member, or Trust Center **without exposing a single filename, line number, repository name, or code excerpt**?

```bash
node bin/zerocbom.mjs scan . --numbers-only --format json
```

Output contains **strictly** schema version, tool version, core source SHA-256 integrity hash, scan timestamp, file count, suppressed count, posture grade, and aggregate counts by tier, category, rule ID, and algorithm. Even in full-detail mode, ZeroCBOM automatically redacts `PrivateKey`, `PresharedKey`, bearer tokens, and raw base64 secret blobs from every stored line excerpt.

---

## Local Stdio MCP Server (Claude Code, Antigravity, Codex, Cursor)

Wire `zerocbom-mcp` as a local zero-egress MCP server (also described in [`server.json`](server.json) for the Official MCP Registry):

```json
{
  "mcpServers": {
    "zerocbom": {
      "command": "node",
      "args": ["/absolute/path/to/zerocbom/bin/zerocbom-mcp.mjs"]
    }
  }
}
```

Exposed MCP tools (100% read-only, zero network calls):

1. **`scan_repo`** (`path`, `numbersOnly?`, `maxFindings?`, `includeTests?`) — Runs the 4-tier scanner and returns structured JSON.
2. **`explain_finding`** (`ruleId`) — Returns the Dec 2 NSA rationale, CycloneDX 1.7 primitive metadata, and copy-paste fix snippet for any rule ID.
3. **`generate_remediation_plan`** (`path`, `includeTests?`) — Groups actionable findings `P0 -> P1 -> P2` with exact `file:line` locations and ready-to-apply config patches.
4. **`export_cyclonedx`** (`path`, `numbersOnly?`, `includeTests?`) — Outputs a valid CycloneDX 1.7 CBOM JSON document.

---

## Single-Pass Commit-Pinned GitHub Action (Post-`CVE-2026-33634` Hygiene)

`action.yml` executes **one single filesystem scan** (`--emit-dir`) to produce SARIF 2.1.0, CycloneDX 1.7, GitHub Actions outputs, and a Markdown step summary — and uses Bash 3.2 `set -u` safe array expansion. Always pin third-party security actions to an immutable 40-character commit SHA:

```yaml
- name: Run ZeroCBOM (zero-egress local CBOM + SARIF)
  id: zerocbom
  uses: <OWNER>/zerocbom@<40_CHAR_IMMUTABLE_COMMIT_SHA>
  with:
    path: '.'
    fail-on: 'p0'
    sarif-output: 'zerocbom.sarif'
    cbom-output: 'cbom-cyclonedx-1.7.json'
    numbers-only-cbom: 'false'
```

See [`.github/workflows/zerocbom-example.yml`](.github/workflows/zerocbom-example.yml) for a full workflow and [`Formula/zerocbom.rb`](Formula/zerocbom.rb) for the Homebrew formula template.

---

## Running Tests

```bash
npm test
```

Runs the full `node --test` suite covering all P0/P1/P2/SAFE rules, `#`/`//`/`/* */` comment skipping, `zerocbom-ignore` suppression, reversed `cert-manager` YAML key order, `go.mod < 1.24` & `Dockerfile` OpenSSL `< 3.5` runtime ceilings, CloudFormation/Envoy/GCP/Azure IaC detectors, CycloneDX 1.7 `kem`/`signature`/`key-agree`/`ae`/`hash`/`protocol` separation, single-pass `--emit-dir` CLI output, static zero-egress enforcement, and a live child-process stdio JSON-RPC test driving `bin/zerocbom-mcp.mjs`.

## License

Apache-2.0 — see [LICENSE](LICENSE).
