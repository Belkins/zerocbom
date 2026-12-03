/**
 * ZeroCBOM v0.2.0 — 4-Tier Dec 2, 2026 NSA PQC Priority Rule Engine.
 *
 * Strictly local, zero dependencies, zero network calls.
 * Encodes the Dec 2, 2026 NSA PQC advisory algorithm inventory + Runtime Ceilings:
 *   - P0: Immediate Transport HNDL + Dec 2 256-bit ECC / Pairing / IaC Traps / Runtime Ceilings / Weak Legacy
 *   - P1: Short-Term Auth, JWT & Certificate Signing Migrations
 *   - P2: NSA-Permitted Interim Stopgaps (RSA-3072/4096, P-384, P-521 — do NOT panic-swap to Ed25519!)
 *   - SAFE: Verified Hybrid PQ KEM / FIPS 204-205 Signatures / PQ Protocols / Safe 256-bit Symmetric & Full SHA-256+
 */

export const TIER_ORDER = { P0: 0, P1: 1, P2: 2, SAFE: 3 };

export const TIER_META = {
  P0: {
    label: 'P0 — Immediate (Transport HNDL, Dec 2 256-bit ECC, IaC Traps & Runtime Ceilings)',
    sarifLevel: 'error',
    nsaStatus: 'urgent-remediation',
  },
  P1: {
    label: 'P1 — Short-Term Auth & Signing Migration',
    sarifLevel: 'warning',
    nsaStatus: 'plan-migration',
  },
  P2: {
    label: 'P2 — NSA Interim Stopgap (Do NOT panic-swap to Ed25519)',
    sarifLevel: 'note',
    nsaStatus: 'interim-stopgap',
  },
  SAFE: {
    label: 'SAFE — Verified Post-Quantum / Safe Primitive (Anti-Panic)',
    sarifLevel: 'none',
    nsaStatus: 'quantum-resistant-or-non-target',
  },
};

const EXT_IAC = new Set(['.tf', '.tfvars', '.hcl', '.yaml', '.yml', '.json', '.bicep']);
const EXT_PROXY = new Set(['.conf', '.nginx', '.caddy', '.yaml', '.yml', '.toml', '.hcl', '.tf']);
const EXT_CODE = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.go', '.rs', '.java', '.rb', '.sh']);
const EXT_ALL = new Set([
  ...EXT_IAC,
  ...EXT_PROXY,
  ...EXT_CODE,
  '.env',
  '.ini',
  '.cfg',
  '.pem',
  '.pub',
]);

export function isSupportedFile(relPath, baseName, ext) {
  const lowerBase = baseName.toLowerCase();
  if (
    lowerBase === 'go.mod' ||
    lowerBase.startsWith('dockerfile') ||
    lowerBase.startsWith('caddyfile') ||
    lowerBase.startsWith('sshd_config') ||
    lowerBase.startsWith('ssh_config') ||
    lowerBase === 'nginx.conf' ||
    lowerBase === 'envoy.yaml' ||
    lowerBase === 'envoy.yml'
  ) {
    return true;
  }
  if (relPath.includes('.github/workflows/') && (ext === '.yml' || ext === '.yaml')) {
    return true;
  }
  return EXT_ALL.has(ext);
}

/**
 * Rule catalog — exported for CLI `zerocbom rules`, MCP `explain_finding`,
 * SARIF driver rule descriptors, CycloneDX 1.7 CBOM components, and remediation planning.
 */
export const RULES = [
  // ==================== P0: IMMEDIATE ====================
  {
    id: 'ZC-P0-AWS-ALB-LEGACY-POLICY',
    tier: 'P0',
    category: 'iac-cloud',
    title: 'AWS ALB/ELB listener uses non-PQ TLS security policy',
    algorithm: {
      name: 'TLS-Classical-ELBPolicy',
      assetType: 'protocol',
      primitive: 'protocol',
      protocolType: 'tls',
      protocolVersion: '1.2',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'AWS ALB/NLB listener explicitly configures a legacy or classical-only ELBSecurityPolicy without hybrid ML-KEM key exchange.',
    nsaDec2Rationale:
      'Classical-only TLS listeners expose recorded traffic to Harvest-Now-Decrypt-Later (HNDL). The Dec 2, 2026 NSA advisory explicitly permits RFC 10024 hybrid key exchange (X25519MLKEM768) for immediate deployment.',
    remediation:
      'Upgrade the listener ssl_policy / SslPolicy to ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 (or CloudFront minimum_protocol_version = "TLSv1.3_2025").',
    remediationCode: 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"',
    mode: 'structural',
  },
  {
    id: 'ZC-P0-AWS-ALB-MISSING-POLICY',
    tier: 'P0',
    category: 'iac-cloud',
    title: 'AWS ALB HTTPS listener omits ssl_policy (silently defaults to ELBSecurityPolicy-2016-08)',
    algorithm: {
      name: 'TLS-1.2-ELBPolicy-2016-08-Default',
      assetType: 'protocol',
      primitive: 'protocol',
      protocolType: 'tls',
      protocolVersion: '1.2',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Terraform/CloudFormation HTTPS/TLS load balancer listener omits ssl_policy / SslPolicy. While the AWS Console defaults to a 2025 PQ policy, IaC providers silently fall back to legacy ELBSecurityPolicy-2016-08 (TLS 1.2 classical).',
    nsaDec2Rationale:
      'This IaC default trap leaves production load balancers on classical TLS 1.2 without X25519MLKEM768 even on newly provisioned stacks.',
    remediation:
      'Set ssl_policy (Terraform) or SslPolicy (CloudFormation) explicitly to "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" on every HTTPS/TLS listener.',
    remediationCode: `resource "aws_lb_listener" "https" {
  protocol   = "HTTPS"
  port       = 443
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}`,
    mode: 'structural',
  },
  {
    id: 'ZC-P0-NGINX-CLASSICAL-CURVE',
    tier: 'P0',
    category: 'transport-tls',
    title: 'Reverse proxy hardcodes classical-only TLS curves (missing X25519MLKEM768)',
    algorithm: {
      name: 'ECDHE-Classical-Only',
      assetType: 'algorithm',
      primitive: 'key-agree',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'NGINX, Envoy, HAProxy, or Caddy configuration explicitly pins classical curves (X25519/prime256v1) without advertising RFC 10024 hybrid X25519MLKEM768.',
    nsaDec2Rationale:
      'Hardcoding classical curves suppresses OpenSSL 3.5+ and Go 1.24+ automatic hybrid ML-KEM negotiation, keeping traffic exposed to HNDL.',
    remediation:
      'On NGINX (OpenSSL >= 3.5), prepend X25519MLKEM768 to ssl_ecdh_curve; on Caddy v2.10+, delete manual curves overrides so Go negotiates X25519MLKEM768 automatically.',
    remediationCode:
      'ssl_protocols TLSv1.3 TLSv1.2;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;',
    mode: 'line',
    exts: EXT_PROXY,
    match: (line) =>
      /\b(ssl_ecdh_curve\s+\S|ecdh_curves\s*[:=]\s*\S|ssl_conf_command\s+Curves\b|curves\s+(?:x25519|p256|prime256v1|secp256r1)\b)/i.test(
        line,
      ) && !/(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM)/i.test(line),
  },
  {
    id: 'ZC-P0-TLS-LEGACY-PROTOCOL',
    tier: 'P0',
    category: 'transport-tls',
    title: 'TLS configuration caps at TLS 1.2 or permits TLS 1.0/1.1 (blocks hybrid PQ KEX)',
    algorithm: {
      name: 'TLS-Legacy-Pre-1.3',
      assetType: 'protocol',
      primitive: 'protocol',
      protocolType: 'tls',
      protocolVersion: '1.2',
      classicalSecurityLevel: 112,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Endpoint, proxy, Envoy/Istio, or SDK config allows deprecated TLS 1.0/1.1 or restricts TLS to 1.2 only (blocking RFC 10024 hybrid X25519MLKEM768).',
    nsaDec2Rationale:
      'Hybrid ML-KEM key exchange (RFC 10024 X25519MLKEM768) requires TLS 1.3. Any TLS 1.2-capped listener cannot negotiate post-quantum key agreement.',
    remediation:
      'Enable TLS 1.3 (disable TLS 1.0/1.1) and pair with hybrid X25519MLKEM768.',
    remediationCode:
      'ssl_protocols TLSv1.3 TLSv1.2;\n# CloudFront: minimum_protocol_version = "TLSv1.3_2025"',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      (/\bssl_protocols\b/i.test(line) &&
        (/\bTLSv1(?:\.0|\.1)?(?![.\d])/.test(line) || !/\bTLSv1\.3\b/.test(line))) ||
      /\bTLSv1\.2_(?:2018|2019|2021)\b/.test(line) ||
      /\bMaxVersion\s*:\s*tls\.VersionTLS12\b/.test(line) ||
      /\bPROTOCOL_TLSv1(?:_1)?(?![.\d])\b/.test(line) ||
      /\b(?:tls_minimum_protocol_version|min_protocol_version|minProtocolVersion)\s*[:=]\s*['"]?(?:TLSv1_0|TLSv1_1|TLSV1_0|TLSV1_1)\b/i.test(
        line,
      ) ||
      /\b(?:tls_maximum_protocol_version|max_protocol_version|maxProtocolVersion)\s*[:=]\s*['"]?(?:TLSv1_0|TLSv1_1|TLSv1_2|TLSV1_0|TLSV1_1|TLSV1_2)\b/i.test(
        line,
      ),
  },
  {
    id: 'ZC-P0-GCP-SSL-POLICY',
    tier: 'P0',
    category: 'iac-cloud',
    title: 'GCP SSL policy permits legacy TLS (< 1.2) or restricts away TLS 1.3 hybrid PQ',
    algorithm: {
      name: 'GCP-Compute-SSL-Policy-Legacy',
      assetType: 'protocol',
      primitive: 'protocol',
      protocolType: 'tls',
      protocolVersion: '1.2',
      classicalSecurityLevel: 112,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Terraform google_compute_ssl_policy allows TLS 1.0/1.1 or pins RESTRICTED profile without TLS 1.3.',
    nsaDec2Rationale:
      'GCP Cloud Load Balancing negotiates hybrid ML-KEM automatically on TLS 1.3; legacy TLS policies keep connections on classical ECDHE.',
    remediation:
      'Set min_tls_version = "TLS_1_2" (or "TLS_1_3") with profile = "MODERN" or "RESTRICTED" enabling TLS 1.3 on google_compute_ssl_policy.',
    remediationCode: `resource "google_compute_ssl_policy" "pqc_ready" {
  name            = "pqc-tls13-policy"
  profile         = "RESTRICTED"
  min_tls_version = "TLS_1_3"
}`,
    mode: 'structural',
  },
  {
    id: 'ZC-P0-AZURE-TLS-POLICY',
    tier: 'P0',
    category: 'iac-cloud',
    title: 'Azure resource sets legacy min_tls_version (< TLS 1.3)',
    algorithm: {
      name: 'Azure-TLS-Policy-Legacy',
      assetType: 'protocol',
      primitive: 'protocol',
      protocolType: 'tls',
      protocolVersion: '1.2',
      classicalSecurityLevel: 112,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Azure Terraform/Bicep/ARM configuration specifies min_tls_version / minimumTlsVersion below TLS 1.3 (TLS1_0, TLS1_1, or TLS1_2-only legacy policy).',
    nsaDec2Rationale:
      'Legacy Azure TLS baselines prevent hybrid ML-KEM negotiation and retain deprecated protocol surfaces.',
    remediation:
      'Upgrade Azure min_tls_version / minimumTlsVersion to "TLS1_3" (or "1.3") where supported and audit Application Gateway SSL policies for TLS 1.3.',
    remediationCode: 'min_tls_version = "TLS1_3"',
    mode: 'line',
    exts: EXT_IAC,
    match: (line) =>
      /\b(?:min_tls_version|minimum_tls_version|minimumTlsVersion|minTlsVersion)\s*[:=]\s*['"]?(?:TLS1_0|TLS1_1|TLSv1_0|TLSv1_1|1\.0|1\.1|TLS1_2|1\.2)['"]?/i.test(
        line,
      ) && !/google_compute/i.test(line),
  },
  {
    id: 'ZC-P0-GOMOD-GO-CEILING',
    tier: 'P0',
    category: 'runtime-ceiling',
    title: 'Go toolchain below 1.24 lacks native crypto/tls X25519MLKEM768 support',
    algorithm: {
      name: 'Go-TLS-Runtime-Pre-1.24',
      assetType: 'protocol',
      primitive: 'protocol',
      protocolType: 'tls',
      protocolVersion: '1.3',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'go.mod declares a Go version older than 1.24. Native RFC 10024 hybrid X25519MLKEM768 key exchange in stdlib crypto/tls landed in Go 1.24.',
    nsaDec2Rationale:
      'Even with TLS 1.3 enabled, Go binaries built against Go < 1.24 silently negotiate classical X25519/P-256 only.',
    remediation:
      'Upgrade go.mod to Go 1.24+ (1.26+ recommended) so stdlib crypto/tls negotiates X25519MLKEM768 automatically.',
    remediationCode: 'go 1.26.2',
    mode: 'structural',
  },
  {
    id: 'ZC-P0-DOCKERFILE-OPENSSL-CEILING',
    tier: 'P0',
    category: 'runtime-ceiling',
    title: 'Dockerfile base image ships OpenSSL < 3.5 (cannot negotiate X25519MLKEM768 / crashes NGINX PQ config)',
    algorithm: {
      name: 'OpenSSL-Runtime-Pre-3.5',
      assetType: 'protocol',
      primitive: 'protocol',
      protocolType: 'tls',
      protocolVersion: '1.3',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Dockerfile uses a legacy base image (Alpine 3.18-3.20, Debian bullseye/bookworm, Ubuntu 20.04/22.04, or NGINX 1.24-1.26) that bundles OpenSSL < 3.5.',
    nsaDec2Rationale:
      'OpenSSL 3.5+ is required for native ML-KEM / X25519MLKEM768 support. Deploying `ssl_ecdh_curve X25519MLKEM768:...` onto OpenSSL < 3.5 triggers a fatal NGINX NGX_LOG_EMERG startup crash.',
    remediation:
      'Upgrade the container base image to an OpenSSL 3.5+ release (e.g., alpine:3.22+, debian:trixie, ubuntu:25.10+, or nginx:1.28+ linked against OpenSSL 3.5+) and verify with `openssl version`.',
    remediationCode: 'FROM nginx:1.28-alpine3.22',
    mode: 'structural',
  },
  {
    id: 'ZC-P0-WIREGUARD-NO-PSK',
    tier: 'P0',
    category: 'vpn-wireguard',
    title: 'WireGuard [Peer] block lacks a 256-bit PresharedKey',
    algorithm: {
      name: 'WireGuard-Noise-IK-Classical',
      assetType: 'protocol',
      primitive: 'protocol',
      protocolType: 'other',
      protocolVersion: 'Noise_IKpsk2',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'WireGuard peer configuration relies solely on classical Curve25519 static/ephemeral DH without a 256-bit PresharedKey.',
    nsaDec2Rationale:
      'On Dec 2, 2026, WireGuard creator Jason Donenfeld highlighted that while WireGuard v2 is in development, adding an offline 256-bit PresharedKey immediately reduces tunnel confidentiality to symmetric 256-bit ChaCha20.',
    remediation:
      'Generate a 256-bit pre-shared key with `wg genpsk` and add `PresharedKey = <key>` to every [Peer] block (or feed an in-tunnel PQ KEM into the PSK slot).',
    remediationCode:
      'wg genpsk > peer.psk\nwg set wg0 peer <PEER_PUBLIC_KEY> preshared-key peer.psk',
    mode: 'structural',
  },
  {
    id: 'ZC-P0-SSH-KEX-CLASSICAL',
    tier: 'P0',
    category: 'ssh',
    title: 'OpenSSH KexAlgorithms omits hybrid post-quantum mlkem768x25519-sha256',
    algorithm: {
      name: 'SSH-Classical-KEX',
      assetType: 'protocol',
      primitive: 'protocol',
      protocolType: 'ssh',
      protocolVersion: '2.0',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'SSH configuration pins KexAlgorithms without listing mlkem768x25519-sha256 (or sntrup761x25519-sha512).',
    nsaDec2Rationale:
      'SSH sessions carrying secrets, git traffic, or production admin commands are prime HNDL targets unless hybrid ML-KEM KEX is preferred.',
    remediation:
      'Upgrade OpenSSH to 10.6+ and prepend mlkem768x25519-sha256 to KexAlgorithms.',
    remediationCode:
      'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      /^\s*KexAlgorithms\s+/i.test(line) &&
      /(?:diffie-hellman|ecdh-sha2|curve25519|gss-)/i.test(line) &&
      !/(mlkem768x25519-sha256|sntrup761x25519-sha512)/i.test(line),
  },
  {
    id: 'ZC-P0-SSH-DRAFT-PQ-KEY',
    tier: 'P0',
    category: 'ssh',
    title: 'Incompatible experimental OpenSSH 10.4/10.5 @openssh.com ML-DSA key format',
    algorithm: {
      name: 'SSH-MLDSA-Draft',
      assetType: 'algorithm',
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 1,
    },
    summary:
      'Detected experimental @openssh.com draft ML-DSA key type from OpenSSH 10.4/10.5, which is wire-incompatible with finalized OpenSSH 10.6 ssh-mldsa44-ed25519 keys.',
    nsaDec2Rationale:
      'Operators adopting OpenSSH hybrid PQ host/user keys should standardize on OpenSSH 10.6 finalized ssh-mldsa44-ed25519 to prevent silent fallback to bare Ed25519.',
    remediation:
      'Regenerate keys on OpenSSH 10.6+ using `ssh-keygen -t mldsa44-ed25519 -a 100`.',
    remediationCode:
      'ssh-keygen -t mldsa44-ed25519 -a 100 -f ~/.ssh/id_mldsa44_ed25519',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) => /\bssh-mldsa\d+-[a-z0-9-]+@openssh\.com\b/i.test(line),
  },
  {
    id: 'ZC-P0-ECC-P256',
    tier: 'P0',
    category: 'ecc-256',
    title: '256-bit NIST P-256 elliptic curve key/config (flagged in Dec 2 NSA inventory)',
    algorithm: {
      name: 'ECDSA-P-256',
      assetType: 'algorithm',
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
      oid: '1.2.840.10045.3.1.7',
    },
    summary:
      'Explicit P-256 / prime256v1 / secp256r1 / ECC_NIST_P256 key generation, KMS spec, or TLS/SSH binding detected.',
    nsaDec2Rationale:
      'The Dec 2, 2026 NSA advisory explicitly directs urgent inventory of elliptic curves other than P-384/P-521 (excluding P-256) while permitting RSA-3072 and P-384 as interim stopgaps.',
    remediation:
      'For interim stopgap keys while planning FIPS 204 ML-DSA migration, rotate KMS/PKI/cert configs from P-256 to ECDSA P-384 (secp384r1 / ECC_NIST_P384) or RSA-3072.',
    remediationCode:
      '# AWS KMS Terraform interim stopgap:\ncustomer_master_key_spec = "ECC_NIST_P384"\n# Certbot:\ncertbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d example.com',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      (/\b(?:ECC_NIST_P256|prime256v1|secp256r1|ecdsa-sha2-nistp256|elliptic\.P256|ec\.SECP256R1|CurveP256|P256_SHA256)\b/.test(line) ||
        /\bnamedCurve\s*[:=]\s*['"]P-256['"]/.test(line)) &&
      !/(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)/i.test(line),
  },
  {
    id: 'ZC-P0-ECC-CURVE25519',
    tier: 'P0',
    category: 'ecc-256',
    title: 'Classical Ed25519 signature key without PQ hybrid (flagged in Dec 2 NSA inventory)',
    algorithm: {
      name: 'Ed25519',
      assetType: 'algorithm',
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
      oid: '1.3.101.112',
    },
    summary:
      'Explicit standalone Ed25519 signature key generation or configuration detected without ML-DSA hybridization.',
    nsaDec2Rationale:
      'Sunday panic checklists told engineers to swap RSA for Ed25519 — the exact inverse of the Dec 2 NSA inventory, which explicitly flags EdDSA (Ed25519) alongside 256-bit curves while keeping RSA-3072/P-384 as stopgaps.',
    remediation:
      'Stop migrating RSA keys into bare Ed25519. Use ssh-mldsa44-ed25519 on OpenSSH 10.6+ and P-384/RSA-3072/ML-DSA for long-lived signing.',
    remediationCode:
      '# OpenSSH 10.6+ hybrid PQ key instead of bare ssh-ed25519:\nssh-keygen -t mldsa44-ed25519 -a 100',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) => {
      if (/(X25519MLKEM768|mlkem768x25519|sntrup761x25519|mldsa\d+-ed25519)/i.test(line)) {
        return false;
      }
      return (
        /\b(?:ssh-ed25519|ed25519\.GenerateKey|Ed25519PrivateKey|ssh-keygen\s+[^\n]*-t\s+ed25519)\b/i.test(line) ||
        /\bgenerateKeyPair(?:Sync)?\(\s*['"]ed25519['"]/i.test(line)
      );
    },
  },
  {
    id: 'ZC-P0-ECC-X25519',
    tier: 'P0',
    category: 'ecc-256',
    title: 'Classical X25519 key agreement without hybrid ML-KEM',
    algorithm: {
      name: 'X25519',
      assetType: 'algorithm',
      primitive: 'key-agree',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
      oid: '1.3.101.110',
    },
    summary:
      'Explicit standalone X25519 / Curve25519 ECDH key agreement detected without ML-KEM hybridization.',
    nsaDec2Rationale:
      'Classical X25519 key exchange is exposed to Harvest-Now-Decrypt-Later (HNDL) and belongs to the 256-bit curve family flagged in the Dec 2 NSA inventory.',
    remediation:
      'Prefer RFC 10024 hybrid X25519MLKEM768 for TLS 1.3 and mlkem768x25519-sha256 for SSH.',
    remediationCode:
      '# Go 1.24+ / OpenSSL 3.5+ hybrid key exchange:\nCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) => {
      if (/(X25519MLKEM768|mlkem768x25519|sntrup761x25519)/i.test(line)) {
        return false;
      }
      return (
        /\b(?:curve25519-sha256|ecdh\.X25519|tls\.X25519)\b/i.test(line) ||
        /\bgenerateKeyPair(?:Sync)?\(\s*['"]x25519['"]/i.test(line)
      );
    },
  },
  {
    id: 'ZC-P0-PAIRING-CRYPTO',
    tier: 'P0',
    category: 'pairing-crypto',
    title: 'Pairing-based elliptic curve detected (BLS12-381 / BN254 — flagged Dec 2 NSA)',
    algorithm: {
      name: 'BLS12-381-BN254-Pairing',
      assetType: 'algorithm',
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Detected pairing-based curve reference (BLS12-381 with 255-bit subgroup order, BN254, or alt_bn128).',
    nsaDec2Rationale:
      'The Dec 2, 2026 NSA advisory explicitly named pairing-based cryptography for urgent inventory alongside 256-bit elliptic curves.',
    remediation:
      'Inventory all threshold signature, ZK, and consensus dependencies using BLS12-381/BN254 and plan migration to hash/lattice-based PQ alternatives (ML-DSA / SLH-DSA / STARKs).',
    remediationCode:
      '# Inventory pairing-based keys and plan FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA) replacements',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) => /\b(bls12[-_]?381|bn254|alt_bn128|bn128)\b/i.test(line),
  },
  {
    id: 'ZC-P0-LEGACY-WEAK',
    tier: 'P0',
    category: 'legacy-weak',
    title: 'Broken or severely weak legacy primitive (RSA-1024 / SHA-1 / MD5 / 3DES / RC4)',
    algorithm: {
      name: 'Legacy-Weak-Crypto',
      assetType: 'algorithm',
      primitive: 'other',
      classicalSecurityLevel: 80,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Detected classically weak or deprecated cryptographic primitive (RSA-1024, SHA-1 signing, 3DES, or RC4).',
    nsaDec2Rationale:
      'Classically weak primitives are already unsafe before any quantum or AI-accelerated attack and must be retired immediately.',
    remediation:
      'Replace immediately with AES-256-GCM / SHA-256+ for symmetric/hashing and RSA-3072+/P-384 or ML-DSA for signatures.',
    remediationCode:
      '# Replace weak algorithms: AES-256-GCM, SHA-256/SHA-384, ML-DSA / RSA-3072+',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      /\b(?:RSA_1024|rsa-key-size\s+1024|modulusLength\s*[:=]\s*1024|DES-EDE3|3DES|RC4-SHA|RC4-MD5|pkcs1_sha1|ssh-dss)\b/i.test(
        line,
      ) || /\brsa\.GenerateKey\([^,]+,\s*1024\)/i.test(line),
  },

  // ==================== P1: SHORT-TERM AUTH & SIGNING ====================
  {
    id: 'ZC-P1-JWT-ECC256',
    tier: 'P1',
    category: 'auth-signing',
    title: 'JWT / OIDC signing uses 256-bit ECC (ES256 or EdDSA)',
    algorithm: {
      name: 'JWT-ES256-EdDSA',
      assetType: 'algorithm',
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Application JWT/OIDC signing or verification explicitly pins ES256 (ECDSA P-256) or EdDSA (Ed25519).',
    nsaDec2Rationale:
      'While short-lived access tokens are less vulnerable to HNDL than TLS transport, long-lived signing keys and refresh tokens on ES256/EdDSA sit inside the Dec 2 NSA 256-bit ECC inventory.',
    remediation:
      'Implement dual-key JWKS rotation so verifiers accept ES384 (P-384) or RS384/PS384 interim stopgaps now and ML-DSA JOSE algorithms once ecosystem libraries standardize.',
    remediationCode: `// Staged dual-verification JWT rotation (ES256 -> ES384 interim stopgap)
const verified = jwt.verify(token, jwksKey, {
  algorithms: ['ES384', 'ES256'], // remove ES256 after token TTL drain
});`,
    mode: 'line',
    exts: EXT_CODE,
    match: (line) =>
      /(['"`])(?:ES256|EdDSA)\1/.test(line) ||
      /\bSigningMethod(?:ES256|EdDSA)\b/.test(line) ||
      /\balgorithm\s*[:=]\s*['"]?(?:ES256|EdDSA)\b/.test(line),
  },
  {
    id: 'ZC-P1-CERTMANAGER-P256',
    tier: 'P1',
    category: 'auth-signing',
    title: 'Kubernetes cert-manager / ACME config issues ECDSA 256-bit leaf keys',
    algorithm: {
      name: 'ACME-ECDSA-256',
      assetType: 'algorithm',
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Detected cert-manager Certificate manifest specifying ECDSA with size 256 (P-256), regardless of YAML field order.',
    nsaDec2Rationale:
      'Updating automated ACME/cert-manager profiles to ECDSA P-384 (size: 384) or RSA 3072 aligns leaf certificates with NSA Dec 2 interim stopgaps in a 5-minute YAML change.',
    remediation:
      'Set `privateKey.size: 384` under `algorithm: ECDSA` in cert-manager Certificate manifests.',
    remediationCode: `spec:
  privateKey:
    algorithm: ECDSA
    size: 384`,
    mode: 'structural',
  },

  // ==================== P2: NSA-PERMITTED INTERIM STOPGAPS ====================
  {
    id: 'ZC-P2-STOPGAP-P384-P521',
    tier: 'P2',
    category: 'interim-stopgap',
    title: 'NSA-permitted interim stopgap: ECDSA P-384 / P-521 (plan FIPS 204 ML-DSA)',
    algorithm: {
      name: 'ECDSA-P-384-P-521',
      assetType: 'algorithm',
      primitive: 'signature',
      classicalSecurityLevel: 192,
      nistQuantumSecurityLevel: 0,
      oid: '1.3.132.0.34',
    },
    summary:
      'Detected ECDSA P-384 (secp384r1 / ES384) or P-521 (secp521r1 / ES512). Explicitly permitted as an interim stopgap in the Dec 2, 2026 NSA inventory.',
    nsaDec2Rationale:
      'Do NOT panic-swap P-384/P-521 into Ed25519. Keep as an interim stopgap while planning your FIPS 204 (ML-DSA) roadmap ahead of NIST 2030 deprecation.',
    remediation:
      'No emergency rotation needed today. Track in your CBOM for scheduled FIPS 204 (ML-DSA) migration.',
    remediationCode:
      '# Keep P-384 / P-521 as NSA Dec 2 interim stopgap; schedule ML-DSA migration before 2030',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      (/\b(?:ECC_NIST_P384|ECC_NIST_P521|secp384r1|secp521r1|elliptic\.P384|elliptic\.P521|CurveP384|CurveP521|ec\.SECP384R1|ec\.SECP521R1)\b/.test(
        line,
      ) ||
        /(['"`])(?:ES384|ES512)\1/.test(line)) &&
      !/SecP384r1MLKEM1024/i.test(line),
  },
  {
    id: 'ZC-P2-STOPGAP-RSA',
    tier: 'P2',
    category: 'interim-stopgap',
    title: 'NSA-permitted interim stopgap: RSA 3072 / 4096 (do NOT panic-swap to Ed25519)',
    algorithm: {
      name: 'RSA-3072-4096',
      assetType: 'algorithm',
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
      oid: '1.2.840.113549.1.1.1',
    },
    summary:
      'Detected RSA 3072 or RSA 4096 key configuration (or RS384/PS384/RS512). Explicitly allowed as an interim root stopgap in the Dec 2 NSA advisory.',
    nsaDec2Rationale:
      'Weekend panic checklists told operators to ditch RSA for Ed25519. NSA Dec 2 explicitly permits RSA-3072 as an interim CNSA 2.0 stopgap until ML-DSA (FIPS 204) replaces both RSA and Ed25519 before 2030/2035.',
    remediation:
      'Keep RSA-3072/4096 for now (do NOT downgrade into bare Ed25519); track for FIPS 204 ML-DSA migration.',
    remediationCode:
      '# Retain RSA-3072/4096 stopgap until FIPS 204 ML-DSA libraries are deployed',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      /\b(?:RSA_3072|RSA_4096|rsa-key-size\s+(?:3072|4096)|modulusLength\s*[:=]\s*(?:3072|4096))\b/.test(line) ||
      /\brsa\.GenerateKey\([^,]+,\s*(?:3072|4096)\)/.test(line) ||
      /(['"`])(?:RS384|RS512|PS384|PS512)\1/.test(line),
  },

  // ==================== SAFE: VERIFIED QUANTUM-RESISTANT / ANTI-PANIC ====================
  {
    id: 'ZC-SAFE-PQ-KEM',
    tier: 'SAFE',
    category: 'quantum-resistant',
    title: 'Verified hybrid post-quantum or FIPS 203 ML-KEM key encapsulation',
    algorithm: {
      name: 'ML-KEM-Hybrid-KEM',
      assetType: 'algorithm',
      primitive: 'kem',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 3,
      oid: '2.16.840.1.101.3.4.4.2',
    },
    summary:
      'Detected standardized hybrid PQ key exchange or FIPS 203 ML-KEM primitive (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM-512/768/1024, mlkem768x25519-sha256, sntrup761x25519-sha512).',
    nsaDec2Rationale:
      'Aligns directly with RFC 10024 and NIST FIPS 203 (ML-KEM) blessed in the Dec 2, 2026 NSA advisory.',
    remediation: 'No action needed — verify live negotiation with https://pqcheck.vercel.app.',
    remediationCode:
      'openssl s_client -connect yourdomain.com:443 -tls1_3 -groups X25519MLKEM768',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      /\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519-sha256|sntrup761x25519-sha512|ML-KEM-(?:512|768|1024))\b/i.test(
        line,
      ),
  },
  {
    id: 'ZC-SAFE-PQ-SIGNATURE',
    tier: 'SAFE',
    category: 'quantum-resistant',
    title: 'Verified post-quantum digital signature (FIPS 204 ML-DSA / FIPS 205 SLH-DSA / OpenSSH 10.6)',
    algorithm: {
      name: 'ML-DSA-SLH-DSA-Signature',
      assetType: 'algorithm',
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 3,
      oid: '2.16.840.1.101.3.4.3.18',
    },
    summary:
      'Detected standardized post-quantum signature algorithm (ML-DSA-44/65/87, SLH-DSA, or finalized OpenSSH 10.6 ssh-mldsa44/65/87-ed25519).',
    nsaDec2Rationale:
      'Aligns with NIST FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) target post-quantum authentication standards.',
    remediation: 'No action needed — retain finalized FIPS 204/205 signature configurations.',
    remediationCode: 'ssh-keygen -t mldsa44-ed25519 -a 100',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      /\b(ssh-mldsa(?:44|65|87)-ed25519|ML-DSA-(?:44|65|87)|SLH-DSA(?:-[A-Z0-9-]+)?)\b/i.test(line) &&
      !/@openssh\.com\b/i.test(line),
  },
  {
    id: 'ZC-SAFE-PQ-PROTOCOL',
    tier: 'SAFE',
    category: 'quantum-resistant',
    title: 'Verified post-quantum cloud TLS security policy (AWS PQ-2025-09 / TLSv1.3_2025)',
    algorithm: {
      name: 'TLS-1.3-PQ-Cloud-Policy',
      assetType: 'protocol',
      primitive: 'protocol',
      protocolType: 'tls',
      protocolVersion: '1.3',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 3,
    },
    summary:
      'Detected cloud load-balancer or CDN TLS 1.3 post-quantum policy (ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09, FIPS-PQ-2025-09, or CloudFront TLSv1.3_2025).',
    nsaDec2Rationale:
      'Closes the AWS ALB/CloudFront IaC default trap and enables hybrid ML-KEM key exchange at the edge.',
    remediation: 'No action needed — verify live negotiation at https://pqcheck.vercel.app.',
    remediationCode: 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      /\b(ELBSecurityPolicy-TLS13-[A-Za-z0-9-]*PQ-[A-Za-z0-9-]+|TLSv1\.3_2025)\b/i.test(line),
  },
  {
    id: 'ZC-SAFE-SYMMETRIC-AEAD',
    tier: 'SAFE',
    category: 'quantum-resistant',
    title: 'Safe 256-bit symmetric AEAD cipher (AES-256-GCM / ChaCha20-Poly1305 — anti-panic)',
    algorithm: {
      name: 'AES-256-GCM-ChaCha20-Poly1305',
      assetType: 'algorithm',
      primitive: 'ae',
      classicalSecurityLevel: 256,
      nistQuantumSecurityLevel: 1,
    },
    summary:
      'Detected 256-bit symmetric AEAD cipher (AES-256-GCM or ChaCha20-Poly1305).',
    nsaDec2Rationale:
      'Not broken by the Dec 2 NSA advisory. Symmetric 256-bit AEAD retains 128-bit post-quantum security margin under Grover bounds.',
    remediation: 'No action needed — retain 256-bit symmetric AEAD ciphers.',
    remediationCode: '# AES-256-GCM and ChaCha20-Poly1305 remain safe',
    mode: 'line',
    exts: EXT_CODE,
    match: (line) =>
      /\b(AES-256-GCM|aes-256-gcm|ChaCha20-Poly1305|chacha20poly1305|TLS_AES_256_GCM_SHA384|TLS_CHACHA20_POLY1305_SHA256)\b/.test(
        line,
      ),
  },
  {
    id: 'ZC-SAFE-HASH',
    tier: 'SAFE',
    category: 'quantum-resistant',
    title: 'Safe cryptographic hash function (full SHA-256 / SHA-384 / SHA-512 — anti-panic)',
    algorithm: {
      name: 'SHA-256-384-512',
      assetType: 'algorithm',
      primitive: 'hash',
      classicalSecurityLevel: 256,
      nistQuantumSecurityLevel: 1,
      oid: '2.16.840.1.101.3.4.2.1',
    },
    summary:
      'Detected full-round SHA-256, SHA-384, or SHA-512 hash usage.',
    nsaDec2Rationale:
      'Full 64-round SHA-256 and SHA-384/512 are NOT broken by the Dec 2 NSA advisory or reduced-round 38-step academic preprints.',
    remediation: 'No action needed — retain full SHA-256/SHA-384/SHA-512 hashing.',
    remediationCode: '# Full 64-round SHA-256 / SHA-384 / SHA-512 remain safe',
    mode: 'line',
    exts: EXT_CODE,
    match: (line) =>
      (/\bcreateHash\(\s*['"]sha(?:256|384|512)['"]\s*\)/.test(line) ||
        /\b(?:sha(?:256|512)\.New|hashlib\.sha(?:256|384|512))\s*\(/.test(line) ||
        /\bSHA-(?:256|384|512)\b/.test(line)) &&
      !/(AES-256-GCM|ChaCha20-Poly1305|mlkem768x25519-sha256|curve25519-sha256|ecdsa-sha2)/i.test(line),
  },
];

export const RULES_BY_ID = Object.fromEntries(RULES.map((r) => [r.id, r]));

/**
 * Redact potential secrets from a matched code/config line before storing excerpts.
 */
export function redactLineExcerpt(rawLine) {
  let s = rawLine.trim();
  if (s.length > 160) {
    s = s.slice(0, 157) + '...';
  }
  // Redact WireGuard / config key assignments
  s = s.replace(
    /(\b(?:PresharedKey|PrivateKey|SecretKey|Secret|Password|ApiKey|Token)\s*[:=]\s*['"]?)([^\s'",;#]+)/gi,
    '$1[REDACTED]',
  );
  // Redact common bearer/API prefixes
  s = s.replace(
    /\b(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g,
    '[REDACTED]',
  );
  // Redact long base64-like key blobs (>36 chars with = or /+)
  s = s.replace(/\b[A-Za-z0-9+/]{36,}={0,2}\b/g, (m) =>
    /^(?:ELBSecurityPolicy|X25519MLKEM|SecP256r1MLKEM|SecP384r1MLKEM|mlkem768x25519|sntrup761x25519)/i.test(m)
      ? m
      : '[REDACTED_KEY]',
  );
  return s;
}

const C_COMMENT_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.go', '.rs', '.java', '.bicep']);
const HASH_COMMENT_EXTS = new Set([
  '.py',
  '.tf',
  '.tfvars',
  '.hcl',
  '.yaml',
  '.yml',
  '.conf',
  '.nginx',
  '.caddy',
  '.sh',
  '.rb',
  '.toml',
  '.ini',
  '.cfg',
  '.env',
]);

/**
 * Parse inline suppression pragma from a raw line:
 *   `zerocbom-ignore` -> { all: true, rules: Set() }
 *   `zerocbom-ignore: RULE-1, RULE-2` -> { all: false, rules: Set(['RULE-1','RULE-2']) }
 */
function parseIgnorePragma(rawLine) {
  const m = rawLine.match(/\bzerocbom-ignore(?:\s*:\s*([A-Z0-9_,\s-]+))?/i);
  if (!m) return null;
  if (!m[1] || !m[1].trim()) {
    return { all: true, rules: new Set() };
  }
  const rules = new Set(
    m[1]
      .split(/[,\s]+/)
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean),
  );
  return { all: rules.size === 0, rules };
}

function mergeSuppression(a, b) {
  if (!a) return b;
  if (!b) return a;
  if (a.all || b.all) return { all: true, rules: new Set() };
  return { all: false, rules: new Set([...a.rules, ...b.rules]) };
}

export function isRuleSuppressed(suppression, ruleId) {
  if (!suppression) return false;
  if (suppression.all) return true;
  return suppression.rules.has(ruleId.toUpperCase());
}

/**
 * Strips comments cleanly per language family while preserving line numbers
 * and recording `zerocbom-ignore` inline / next-line pragmas.
 */
export function preprocessFileLines(content, ext, baseName) {
  const rawLines = content.split(/\r?\n/);
  const lb = baseName.toLowerCase();
  const isCStyle = C_COMMENT_EXTS.has(ext) || ext === '.tf' || ext === '.hcl';
  const isHashStyle =
    HASH_COMMENT_EXTS.has(ext) ||
    lb === 'go.mod' ||
    lb.startsWith('dockerfile') ||
    lb.startsWith('caddyfile') ||
    lb.startsWith('sshd_config') ||
    lb.startsWith('ssh_config');
  const isIniSemiStyle = ext === '.ini' || ext === '.conf' || lb.startsWith('wg');

  let inBlockComment = false;
  const processed = [];

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const pragma = parseIgnorePragma(raw);

    let code = '';
    if (!isCStyle && !isHashStyle && !isIniSemiStyle) {
      code = raw;
    } else {
      let inSingle = false;
      let inDouble = false;
      let inTemplate = false;
      let escaped = false;

      for (let j = 0; j < raw.length; j++) {
        const ch = raw[j];
        const next = raw[j + 1] || '';

        if (inBlockComment) {
          if (ch === '*' && next === '/') {
            inBlockComment = false;
            j++;
          }
          continue;
        }

        if (inSingle || inDouble || inTemplate) {
          code += ch;
          if (escaped) {
            escaped = false;
          } else if (ch === '\\') {
            escaped = true;
          } else if (inSingle && ch === "'") {
            inSingle = false;
          } else if (inDouble && ch === '"') {
            inDouble = false;
          } else if (inTemplate && ch === '`') {
            inTemplate = false;
          }
          continue;
        }

        if (isCStyle && ch === '/' && next === '*') {
          inBlockComment = true;
          j++;
          continue;
        }
        if (isCStyle && ch === '/' && next === '/') {
          break;
        }
        if (isHashStyle && ch === '#') {
          break;
        }
        if (isIniSemiStyle && ch === ';' && code.trim() === '') {
          break;
        }

        if (ch === "'" && (isCStyle || ext === '.py' || ext === '.rb' || ext === '.sh' || ext === '.yaml' || ext === '.yml')) {
          inSingle = true;
        } else if (ch === '"') {
          inDouble = true;
        } else if (ch === '`' && (ext === '.js' || ext === '.mjs' || ext === '.cjs' || ext === '.ts' || ext === '.tsx' || ext === '.go')) {
          inTemplate = true;
        }
        code += ch;
      }
    }

    const isCommentOrEmpty = code.trim().length === 0;
    processed.push({
      lineNum: i + 1,
      raw,
      code,
      isCommentOrEmpty,
      pragma,
      suppressed: pragma,
    });
  }

  // Propagate comment-only `zerocbom-ignore` line to the immediately following line
  for (let i = 0; i < processed.length - 1; i++) {
    if (processed[i].isCommentOrEmpty && processed[i].pragma) {
      processed[i + 1].suppressed = mergeSuppression(processed[i + 1].suppressed, processed[i].pragma);
    }
  }

  return processed;
}

/**
 * Structural detectors run over comment-stripped content (multi-line IaC blocks,
 * CloudFormation, GCP SSL policies, WireGuard INI peer sections, cert-manager YAML specs,
 * go.mod version ceilings, Dockerfile OpenSSL ceilings).
 */
export function runStructuralDetectors(relPath, baseName, ext, content, processedLines) {
  const hits = [];
  const lb = baseName.toLowerCase();
  const lines = processedLines || preprocessFileLines(content, ext, baseName);
  const codeLines = lines.map((l) => l.code);
  const cleanContent = codeLines.join('\n');

  const lineOfOffset = (src, offset) => {
    let line = 1;
    for (let i = 0; i < offset && i < src.length; i++) {
      if (src.charCodeAt(i) === 10) line++;
    }
    return line;
  };

  const extractBracedBlock = (src, startOffset) => {
    let depth = 0;
    let endOffset = startOffset;
    let started = false;
    for (let i = startOffset; i < src.length; i++) {
      if (src[i] === '{') {
        depth++;
        started = true;
      } else if (src[i] === '}') {
        depth--;
        if (started && depth === 0) {
          endOffset = i + 1;
          break;
        }
      }
    }
    return src.slice(startOffset, endOffset || Math.min(src.length, startOffset + 2000));
  };

  // 1. Terraform aws_lb_listener / aws_alb_listener HTTPS blocks
  if (ext === '.tf' || ext === '.hcl' || ext === '.tfvars') {
    const lbBlockRe = /resource\s+"aws_(?:alb|lb)_listener"\s+"([^"]+)"\s*\{/g;
    let m;
    while ((m = lbBlockRe.exec(cleanContent)) !== null) {
      const startOffset = m.index;
      const block = extractBracedBlock(cleanContent, startOffset);
      const isHttpsOrTls = /protocol\s*=\s*"(?:HTTPS|TLS)"/i.test(block);
      if (!isHttpsOrTls) continue;

      const policyMatch = block.match(/ssl_policy\s*=\s*"([^"]+)"/);
      if (!policyMatch) {
        const lineNum = lineOfOffset(cleanContent, startOffset);
        hits.push({
          ruleId: 'ZC-P0-AWS-ALB-MISSING-POLICY',
          line: lineNum,
          excerpt: redactLineExcerpt(lines[lineNum - 1]?.raw || m[0]),
        });
      } else {
        const pol = policyMatch[1];
        if (!/-PQ-/i.test(pol)) {
          const lineNum = lineOfOffset(cleanContent, startOffset + policyMatch.index);
          hits.push({
            ruleId: 'ZC-P0-AWS-ALB-LEGACY-POLICY',
            line: lineNum,
            excerpt: redactLineExcerpt(lines[lineNum - 1]?.raw || policyMatch[0]),
          });
        }
      }
    }

    // 1b. Terraform GCP google_compute_ssl_policy blocks
    const gcpPolicyRe = /resource\s+"google_compute_ssl_policy"\s+"([^"]+)"\s*\{/g;
    while ((m = gcpPolicyRe.exec(cleanContent)) !== null) {
      const startOffset = m.index;
      const block = extractBracedBlock(cleanContent, startOffset);
      const minTlsMatch = block.match(/min_tls_version\s*=\s*"([^"]+)"/);
      const profileMatch = block.match(/profile\s*=\s*"([^"]+)"/);
      const minTls = minTlsMatch ? minTlsMatch[1].toUpperCase() : '';
      const profile = profileMatch ? profileMatch[1].toUpperCase() : '';

      const legacyMin = minTls === 'TLS_1_0' || minTls === 'TLS_1_1';
      const restrictedNo13 = profile === 'RESTRICTED' && minTls !== 'TLS_1_3';
      if (legacyMin || restrictedNo13) {
        const offset = minTlsMatch ? startOffset + minTlsMatch.index : startOffset;
        const lineNum = lineOfOffset(cleanContent, offset);
        hits.push({
          ruleId: 'ZC-P0-GCP-SSL-POLICY',
          line: lineNum,
          excerpt: redactLineExcerpt(lines[lineNum - 1]?.raw || m[0]),
        });
      }
    }
  }

  // 2. CloudFormation AWS::ElasticLoadBalancingV2::Listener (YAML & JSON)
  if ((ext === '.yaml' || ext === '.yml') && /AWS::ElasticLoadBalancingV2::Listener/.test(cleanContent)) {
    for (let i = 0; i < codeLines.length; i++) {
      const line = codeLines[i];
      if (!/Type\s*:\s*['"]?AWS::ElasticLoadBalancingV2::Listener['"]?/.test(line)) continue;

      const typeIndent = line.match(/^(\s*)/)[1].length;
      const blockLines = [];
      for (let j = i + 1; j < codeLines.length; j++) {
        const cur = codeLines[j];
        if (!cur.trim()) {
          blockLines.push({ idx: j, text: cur });
          continue;
        }
        const indent = cur.match(/^(\s*)/)[1].length;
        if (indent < typeIndent) break;
        if (indent === typeIndent && /^[A-Za-z0-9_-]+\s*:/.test(cur.trim()) && !/^(?:Properties|DependsOn|Condition|Metadata)\s*:/.test(cur.trim())) {
          break;
        }
        blockLines.push({ idx: j, text: cur });
      }

      const blockText = blockLines.map((b) => b.text).join('\n');
      if (!/\bProtocol\s*:\s*['"]?(?:HTTPS|TLS)['"]?\b/i.test(blockText)) continue;

      const sslLine = blockLines.find((b) => /\bSslPolicy\s*:\s*\S+/.test(b.text));
      if (!sslLine) {
        hits.push({
          ruleId: 'ZC-P0-AWS-ALB-MISSING-POLICY',
          line: i + 1,
          excerpt: redactLineExcerpt(lines[i].raw),
        });
      } else if (!/-PQ-/i.test(sslLine.text)) {
        hits.push({
          ruleId: 'ZC-P0-AWS-ALB-LEGACY-POLICY',
          line: sslLine.idx + 1,
          excerpt: redactLineExcerpt(lines[sslLine.idx].raw),
        });
      }
    }
  } else if (ext === '.json' && /AWS::ElasticLoadBalancingV2::Listener/.test(cleanContent)) {
    const cfnJsonRe = /"Type"\s*:\s*"AWS::ElasticLoadBalancingV2::Listener"/g;
    let m;
    while ((m = cfnJsonRe.exec(cleanContent)) !== null) {
      // Find enclosing JSON object start '{'
      let braceIdx = cleanContent.lastIndexOf('{', m.index);
      if (braceIdx === -1) braceIdx = m.index;
      const block = extractBracedBlock(cleanContent, braceIdx);
      if (!/"Protocol"\s*:\s*"(?:HTTPS|TLS)"/i.test(block)) continue;
      const polMatch = block.match(/"SslPolicy"\s*:\s*"([^"]+)"/);
      if (!polMatch) {
        const lineNum = lineOfOffset(cleanContent, m.index);
        hits.push({
          ruleId: 'ZC-P0-AWS-ALB-MISSING-POLICY',
          line: lineNum,
          excerpt: redactLineExcerpt(lines[lineNum - 1]?.raw || m[0]),
        });
      } else if (!/-PQ-/i.test(polMatch[1])) {
        const lineNum = lineOfOffset(cleanContent, braceIdx + polMatch.index);
        hits.push({
          ruleId: 'ZC-P0-AWS-ALB-LEGACY-POLICY',
          line: lineNum,
          excerpt: redactLineExcerpt(lines[lineNum - 1]?.raw || polMatch[0]),
        });
      }
    }
  }

  // 2b. Generic explicit non-PQ ELBSecurityPolicy references in IaC/Code
  if (EXT_IAC.has(ext) || EXT_CODE.has(ext)) {
    for (let i = 0; i < codeLines.length; i++) {
      const line = codeLines[i];
      if (!line.trim()) continue;
      if (/\bELBSecurityPolicy-[A-Za-z0-9-]+\b/.test(line) && !/-PQ-/i.test(line)) {
        // Avoid double-reporting Terraform/CFN blocks already caught above
        if (ext === '.tf' && /ssl_policy\s*=/.test(line)) continue;
        if ((ext === '.yaml' || ext === '.yml' || ext === '.json') && /SslPolicy/i.test(line) && /AWS::ElasticLoadBalancingV2::Listener/.test(cleanContent)) {
          continue;
        }
        hits.push({
          ruleId: 'ZC-P0-AWS-ALB-LEGACY-POLICY',
          line: i + 1,
          excerpt: redactLineExcerpt(lines[i].raw),
        });
      }
    }
  }

  // 3. WireGuard config: [Peer] blocks missing PresharedKey
  const looksLikeWireGuard =
    (ext === '.conf' || lb.startsWith('wg')) &&
    /^\s*\[Interface\]\s*$/m.test(cleanContent) &&
    /^\s*\[Peer\]\s*$/m.test(cleanContent);
  if (looksLikeWireGuard) {
    let inPeer = false;
    let peerStartLine = 0;
    let hasPsk = false;
    const flushPeer = () => {
      if (inPeer && !hasPsk) {
        hits.push({
          ruleId: 'ZC-P0-WIREGUARD-NO-PSK',
          line: peerStartLine,
          excerpt: '[Peer] block missing PresharedKey (classical Curve25519 only)',
        });
      }
    };
    for (let i = 0; i < codeLines.length; i++) {
      const trimmed = codeLines[i].trim();
      if (!trimmed) continue;
      if (/^\[Peer\]$/i.test(trimmed)) {
        flushPeer();
        inPeer = true;
        peerStartLine = i + 1;
        hasPsk = false;
      } else if (/^\[.+\]$/.test(trimmed)) {
        flushPeer();
        inPeer = false;
      } else if (inPeer && /^PresharedKey\s*=\s*\S+/i.test(trimmed)) {
        hasPsk = true;
      }
    }
    flushPeer();
  }

  // 4. Kubernetes cert-manager ECDSA size: 256 (key-order independent!)
  if ((ext === '.yaml' || ext === '.yml') && /\bprivateKey\s*:/.test(cleanContent)) {
    for (let i = 0; i < codeLines.length; i++) {
      const pkMatch = codeLines[i].match(/^(\s*)privateKey\s*:/);
      if (!pkMatch) continue;
      const baseIndent = pkMatch[1].length;
      let hasEcdsa = false;
      let size256Line = 0;
      let algLine = 0;
      for (let j = i + 1; j < codeLines.length; j++) {
        const cur = codeLines[j];
        if (!cur.trim()) continue;
        const indent = cur.match(/^(\s*)/)[1].length;
        if (indent <= baseIndent) break;
        if (/\balgorithm\s*:\s*['"]?ECDSA['"]?\b/i.test(cur)) {
          hasEcdsa = true;
          algLine = j + 1;
        }
        if (/\bsize\s*:\s*256\b/.test(cur)) {
          size256Line = j + 1;
        }
      }
      if (hasEcdsa && size256Line > 0) {
        const reportLine = algLine || size256Line;
        hits.push({
          ruleId: 'ZC-P1-CERTMANAGER-P256',
          line: reportLine,
          excerpt: redactLineExcerpt(lines[reportLine - 1].raw + ' (ECDSA size: 256)'),
        });
      }
    }
  }

  // 5. Go runtime ceiling (`go.mod` Go < 1.24 lacks native crypto/tls X25519MLKEM768)
  if (lb === 'go.mod') {
    for (let i = 0; i < codeLines.length; i++) {
      const m = codeLines[i].match(/^\s*go\s+(\d+)\.(\d+)(?:\.(\d+))?\b/);
      if (!m) continue;
      const major = Number(m[1]);
      const minor = Number(m[2]);
      if (major === 1 && minor < 24) {
        hits.push({
          ruleId: 'ZC-P0-GOMOD-GO-CEILING',
          line: i + 1,
          excerpt: redactLineExcerpt(lines[i].raw),
        });
      }
      break;
    }
  }

  // 6. Dockerfile base-image OpenSSL < 3.5 ceiling
  if (lb.startsWith('dockerfile')) {
    const legacyBaseRe =
      /(?:^|\/)(?:alpine:3\.(?:1\d|20)(?:\.\d+)?|debian:(?:buster|bullseye|bookworm)(?:-[a-z0-9.-]+)?|ubuntu:(?:18\.04|20\.04|22\.04|bionic|focal|jammy)|nginx:1\.(?:2[0-6])(?:\.\d+)?(?:-[a-z0-9.-]+)?|[a-z0-9_-]+:[^\s]*-(?:alpine3\.(?:1\d|20)|bullseye|bookworm))(?=$|\s|@)/i;
    for (let i = 0; i < codeLines.length; i++) {
      const m = codeLines[i].match(/^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)/i);
      if (!m) continue;
      const imageRef = m[1];
      if (legacyBaseRe.test(imageRef)) {
        hits.push({
          ruleId: 'ZC-P0-DOCKERFILE-OPENSSL-CEILING',
          line: i + 1,
          excerpt: redactLineExcerpt(lines[i].raw),
        });
      }
    }
  }

  // 7. Multi-line YAML Envoy/Istio `ecdh_curves:` block without ML-KEM
  if ((ext === '.yaml' || ext === '.yml') && /\becdh_curves\s*:\s*$/m.test(cleanContent)) {
    for (let i = 0; i < codeLines.length; i++) {
      const m = codeLines[i].match(/^(\s*)ecdh_curves\s*:\s*$/i);
      if (!m) continue;
      const baseIndent = m[1].length;
      const curveItems = [];
      for (let j = i + 1; j < codeLines.length; j++) {
        const cur = codeLines[j];
        if (!cur.trim()) continue;
        const indent = cur.match(/^(\s*)/)[1].length;
        if (indent <= baseIndent) break;
        curveItems.push(cur.trim());
      }
      if (curveItems.length > 0 && !/(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM)/i.test(curveItems.join(' '))) {
        hits.push({
          ruleId: 'ZC-P0-NGINX-CLASSICAL-CURVE',
          line: i + 1,
          excerpt: redactLineExcerpt(`ecdh_curves: [${curveItems.join(', ')}]`),
        });
      }
    }
  }

  return hits;
}
