/**
 * ZeroCBOM 4-Tier Dec 2, 2026 NSA PQC Priority Rule Engine.
 *
 * Strictly local, zero dependencies, zero network calls.
 * Encodes the Dec 2, 2026 NSA PQC advisory algorithm inventory:
 *   - P0: Immediate Transport HNDL + Dec 2 256-bit ECC / Pairing / IaC Traps / Weak Legacy
 *   - P1: Short-Term Auth, JWT & Certificate Signing Migrations
 *   - P2: NSA-Permitted Interim Stopgaps (RSA-3072/4096, P-384, P-521 — do NOT panic-swap to Ed25519!)
 *   - SAFE: Verified Hybrid PQ / NIST FIPS 203-205 / Safe 256-bit Symmetric & Full SHA-256+
 */

export const TIER_ORDER = { P0: 0, P1: 1, P2: 2, SAFE: 3 };

export const TIER_META = {
  P0: {
    label: 'P0 — Immediate (Transport HNDL & NSA Dec 2 256-bit ECC / IaC Trap)',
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

const EXT_IAC = new Set(['.tf', '.tfvars', '.hcl', '.yaml', '.yml', '.json']);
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
 * SARIF driver rule descriptors, and remediation planning.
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
      primitive: 'key-agree',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'AWS ALB/NLB listener explicitly configures a legacy or classical-only ELBSecurityPolicy without hybrid ML-KEM key exchange.',
    nsaDec2Rationale:
      'Classical-only TLS listeners expose recorded traffic to Harvest-Now-Decrypt-Later (HNDL). The Dec 2, 2026 NSA advisory explicitly permits RFC 10024 hybrid key exchange (X25519MLKEM768) for immediate deployment.',
    remediation:
      'Upgrade the listener ssl_policy to ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 (or CloudFront minimum_protocol_version = "TLSv1.3_2025").',
    remediationCode:
      'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"',
    mode: 'structural',
  },
  {
    id: 'ZC-P0-AWS-ALB-MISSING-POLICY',
    tier: 'P0',
    category: 'iac-cloud',
    title: 'AWS ALB HTTPS listener omits ssl_policy (silently defaults to ELBSecurityPolicy-2016-08)',
    algorithm: {
      name: 'TLS-1.2-ELBPolicy-2016-08-Default',
      primitive: 'key-agree',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Terraform/CloudFormation HTTPS/TLS load balancer listener omits ssl_policy. While the AWS Console defaults to a 2025 PQ policy, IaC providers silently fall back to legacy ELBSecurityPolicy-2016-08 (TLS 1.2 classical).',
    nsaDec2Rationale:
      'This IaC default trap leaves production load balancers on classical TLS 1.2 without X25519MLKEM768 even on newly provisioned stacks.',
    remediation:
      'Set ssl_policy explicitly to "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" on every HTTPS/TLS aws_lb_listener resource.',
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
      /\b(ssl_ecdh_curve|ecdh_curves|ssl_conf_command\s+Curves|curves\s+(?:x25519|p256|prime256v1|secp256r1))\b/i.test(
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
      primitive: 'key-agree',
      classicalSecurityLevel: 112,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Endpoint or proxy config allows deprecated TLS 1.0/1.1 or restricts TLS to 1.2 only (e.g., ssl_protocols TLSv1.2;, CloudFront TLSv1.2_2021, or MaxVersion: VersionTLS12).',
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
      /\bPROTOCOL_TLSv1(?:_1)?(?![.\d])\b/.test(line),
  },
  {
    id: 'ZC-P0-WIREGUARD-NO-PSK',
    tier: 'P0',
    category: 'vpn-wireguard',
    title: 'WireGuard [Peer] block lacks a 256-bit PresharedKey',
    algorithm: {
      name: 'WireGuard-Noise-IK-Classical',
      primitive: 'key-agree',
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
      primitive: 'key-agree',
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
      /\b(ECC_NIST_P256|prime256v1|secp256r1|ecdsa-sha2-nistp256|elliptic\.P256|ec\.SECP256R1|CurveP256|namedCurve\s*[:=]\s*['"]P-256['"]|P256_SHA256)\b/.test(
        line,
      ) && !/(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)/i.test(line),
  },
  {
    id: 'ZC-P0-ECC-CURVE25519',
    tier: 'P0',
    category: 'ecc-256',
    title: 'Classical Curve25519 (Ed25519 / X25519) key or exchange without PQ hybrid',
    algorithm: {
      name: 'Ed25519-X25519',
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
      oid: '1.3.101.112',
    },
    summary:
      'Explicit standalone Ed25519 or X25519 key generation/configuration detected without ML-KEM or ML-DSA hybridization.',
    nsaDec2Rationale:
      'Sunday panic checklists told engineers to swap RSA for Ed25519 — the exact inverse of the Dec 2 NSA inventory, which explicitly flags EdDSA (Ed25519) alongside 256-bit curves while keeping RSA-3072/P-384 as stopgaps.',
    remediation:
      'Stop migrating RSA keys into bare Ed25519. Use X25519MLKEM768 for TLS, mlkem768x25519-sha256 + ssh-mldsa44-ed25519 on OpenSSH 10.6+, and P-384/RSA-3072/ML-DSA for long-lived signing.',
    remediationCode:
      '# OpenSSH 10.6+ hybrid PQ key instead of bare ssh-ed25519:\nssh-keygen -t mldsa44-ed25519 -a 100',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) => {
      if (/(X25519MLKEM768|mlkem768x25519|sntrup761x25519|mldsa\d+-ed25519)/i.test(line)) {
        return false;
      }
      return /\b(ssh-ed25519|ed25519\.GenerateKey|Ed25519PrivateKey|generateKeyPair(?:Sync)?\(\s*['"](?:ed25519|x25519)['"]|curve25519-sha256|ecdh\.X25519|tls\.X25519|ssh-keygen\s+[^\n]*-t\s+ed25519)\b/i.test(
        line,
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
      /\b(RSA_1024|rsa-key-size\s+1024|modulusLength\s*[:=]\s*1024|rsa\.GenerateKey\([^,]+,\s*1024\)|DES-EDE3|3DES|RC4-SHA|RC4-MD5|pkcs1_sha1|ssh-dss)\b/i.test(
        line,
      ),
  },

  // ==================== P1: SHORT-TERM AUTH & SIGNING ====================
  {
    id: 'ZC-P1-JWT-ECC256',
    tier: 'P1',
    category: 'auth-signing',
    title: 'JWT / OIDC signing uses 256-bit ECC (ES256 or EdDSA)',
    algorithm: {
      name: 'JWT-ES256-EdDSA',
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
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
    },
    summary:
      'Detected cert-manager Certificate manifest specifying ECDSA with size 256 (P-256) or Certbot ECDSA without P-384.',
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
      /\b(ECC_NIST_P384|ECC_NIST_P521|secp384r1|secp521r1|elliptic\.P384|elliptic\.P521|CurveP384|CurveP521|ec\.SECP384R1|ec\.SECP521R1|['"]ES384['"]|['"]ES512['"])\b/.test(
        line,
      ) && !/SecP384r1MLKEM1024/i.test(line),
  },
  {
    id: 'ZC-P2-STOPGAP-RSA',
    tier: 'P2',
    category: 'interim-stopgap',
    title: 'NSA-permitted interim stopgap: RSA 3072 / 4096 (do NOT panic-swap to Ed25519)',
    algorithm: {
      name: 'RSA-3072-4096',
      primitive: 'signature',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 0,
      oid: '1.2.840.113549.1.1.1',
    },
    summary:
      'Detected RSA 3072 or RSA 4096 key configuration (or RS384/PS384/RS512). Explicitly allowed as an interim root stopgap in the Dec 2 NSA advisory.',
    nsaDec2Rationale:
      'Weekend panic checklists told operators to ditch RSA for Ed25519. NSA Dec 2 explicitly permits RSA-3072 (and legacy 2048) as stopgaps until ML-DSA (FIPS 204) replaces both RSA and Ed25519 before 2030/2035.',
    remediation:
      'Keep RSA-3072/4096 for now (do NOT downgrade into bare Ed25519); track for FIPS 204 ML-DSA migration.',
    remediationCode:
      '# Retain RSA-3072/4096 stopgap until FIPS 204 ML-DSA libraries are deployed',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      /\b(RSA_3072|RSA_4096|rsa-key-size\s+(?:3072|4096)|modulusLength\s*[:=]\s*(?:3072|4096)|rsa\.GenerateKey\([^,]+,\s*(?:3072|4096)\)|['"](?:RS384|RS512|PS384|PS512)['"])\b/.test(
        line,
      ),
  },

  // ==================== SAFE: VERIFIED QUANTUM-RESISTANT / ANTI-PANIC ====================
  {
    id: 'ZC-SAFE-HYBRID-PQ',
    tier: 'SAFE',
    category: 'quantum-resistant',
    title: 'Verified hybrid post-quantum or NIST FIPS 203/204/205 primitive',
    algorithm: {
      name: 'ML-KEM-ML-DSA-Hybrid-PQ',
      primitive: 'kem',
      classicalSecurityLevel: 128,
      nistQuantumSecurityLevel: 3,
    },
    summary:
      'Detected standardized hybrid PQ key exchange or NIST FIPS 203/204/205 algorithm (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM, ML-DSA, SLH-DSA, mlkem768x25519-sha256, ssh-mldsa44-ed25519, or AWS PQ ELB policy).',
    nsaDec2Rationale:
      'Aligns directly with RFC 10024 and NIST FIPS 203/204/205 standards blessed in the Dec 2, 2026 NSA advisory.',
    remediation: 'No action needed — verify live negotiation with https://pqcheck.vercel.app.',
    remediationCode:
      'openssl s_client -connect yourdomain.com:443 -tls1_3 -groups X25519MLKEM768',
    mode: 'line',
    exts: EXT_ALL,
    match: (line) =>
      /\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09|TLSv1\.3_2025|mlkem768x25519-sha256|sntrup761x25519-sha512|ssh-mldsa(?:44|65|87)-ed25519|ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87)|SLH-DSA)\b/i.test(
        line,
      ) && !/@openssh\.com\b/i.test(line),
  },
  {
    id: 'ZC-SAFE-SYMMETRIC-HASH',
    tier: 'SAFE',
    category: 'quantum-resistant',
    title: 'Safe symmetric cipher or full SHA-256/384/512 hash (anti-panic non-target)',
    algorithm: {
      name: 'AES-256-ChaCha20-SHA256',
      primitive: 'ae',
      classicalSecurityLevel: 256,
      nistQuantumSecurityLevel: 1,
    },
    summary:
      'Detected 256-bit symmetric AEAD (AES-256-GCM / ChaCha20-Poly1305) or full SHA-256/SHA-384/SHA-512 hash.',
    nsaDec2Rationale:
      'Not broken by the Dec 2 NSA advisory or overnight reduced-round 38-step SHA-256 academic preprints. Focus engineering time on asymmetric key exchange and 256-bit ECC instead.',
    remediation: 'No action needed — retain 256-bit symmetric ciphers and full SHA-256/384/512.',
    remediationCode: '# AES-256-GCM, ChaCha20-Poly1305, and full 64-round SHA-256 remain safe',
    mode: 'line',
    exts: EXT_CODE,
    match: (line) =>
      /\b(AES-256-GCM|aes-256-gcm|ChaCha20-Poly1305|chacha20poly1305|TLS_AES_256_GCM_SHA384|TLS_CHACHA20_POLY1305_SHA256)\b/.test(
        line,
      ),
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
  s = s.replace(/\b(sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g, '[REDACTED]');
  // Redact long base64-like key blobs (>36 chars with = or /+)
  s = s.replace(/\b[A-Za-z0-9+/]{36,}={0,2}\b/g, (m) =>
    /^(?:ELBSecurityPolicy|X25519MLKEM|SecP256r1MLKEM|SecP384r1MLKEM|mlkem768x25519|sntrup761x25519)/i.test(m)
      ? m
      : '[REDACTED_KEY]',
  );
  return s;
}

/**
 * Structural detectors run over the full file content (multi-line IaC blocks,
 * WireGuard INI peer sections, cert-manager YAML specs).
 */
export function runStructuralDetectors(relPath, baseName, ext, content) {
  const hits = [];
  const lines = content.split(/\r?\n/);

  const lineOfOffset = (offset) => {
    let line = 1;
    for (let i = 0; i < offset && i < content.length; i++) {
      if (content.charCodeAt(i) === 10) line++;
    }
    return line;
  };

  // 1. Terraform aws_lb_listener / aws_alb_listener HTTPS blocks
  if (ext === '.tf' || ext === '.hcl' || ext === '.tfvars') {
    const lbBlockRe = /resource\s+"aws_(?:alb|lb)_listener"\s+"([^"]+)"\s*\{/g;
    let m;
    while ((m = lbBlockRe.exec(content)) !== null) {
      const startOffset = m.index;
      // Find matching closing brace (bounded simple brace depth scan)
      let depth = 0;
      let endOffset = startOffset;
      let started = false;
      for (let i = startOffset; i < content.length; i++) {
        if (content[i] === '{') {
          depth++;
          started = true;
        } else if (content[i] === '}') {
          depth--;
          if (started && depth === 0) {
            endOffset = i + 1;
            break;
          }
        }
      }
      const block = content.slice(startOffset, endOffset || Math.min(content.length, startOffset + 1500));
      const isHttpsOrTls = /protocol\s*=\s*"(?:HTTPS|TLS)"/i.test(block);
      if (!isHttpsOrTls) continue;

      const policyMatch = block.match(/ssl_policy\s*=\s*"([^"]+)"/);
      if (!policyMatch) {
        const lineNum = lineOfOffset(startOffset);
        hits.push({
          ruleId: 'ZC-P0-AWS-ALB-MISSING-POLICY',
          line: lineNum,
          excerpt: redactLineExcerpt(lines[lineNum - 1] || m[0]),
        });
      } else {
        const pol = policyMatch[1];
        if (!/-PQ-/i.test(pol)) {
          const lineNum = lineOfOffset(startOffset + policyMatch.index);
          hits.push({
            ruleId: 'ZC-P0-AWS-ALB-LEGACY-POLICY',
            line: lineNum,
            excerpt: redactLineExcerpt(lines[lineNum - 1] || policyMatch[0]),
          });
        }
      }
    }
  }

  // 2. CloudFormation / YAML / JSON explicit non-PQ ELBSecurityPolicy
  if (EXT_IAC.has(ext) || EXT_CODE.has(ext)) {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/^\s*#/.test(line) || /^\s*\/\//.test(line)) continue;
      if (/\bELBSecurityPolicy-[A-Za-z0-9-]+\b/.test(line) && !/-PQ-/i.test(line)) {
        // Avoid double-reporting Terraform block already caught above
        if (ext === '.tf' && /ssl_policy\s*=/.test(line)) continue;
        hits.push({
          ruleId: 'ZC-P0-AWS-ALB-LEGACY-POLICY',
          line: i + 1,
          excerpt: redactLineExcerpt(line),
        });
      }
    }
  }

  // 3. WireGuard config: [Peer] blocks missing PresharedKey
  const looksLikeWireGuard =
    (ext === '.conf' || baseName.toLowerCase().startsWith('wg')) &&
    /^\s*\[Interface\]\s*$/m.test(content) &&
    /^\s*\[Peer\]\s*$/m.test(content);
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
    for (let i = 0; i < lines.length; i++) {
      const trimmed = lines[i].trim();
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

  // 4. Kubernetes cert-manager ECDSA size: 256
  if ((ext === '.yaml' || ext === '.yml') && /privateKey\s*:/.test(content) && /algorithm\s*:\s*ECDSA/i.test(content)) {
    for (let i = 0; i < lines.length; i++) {
      if (/algorithm\s*:\s*ECDSA/i.test(lines[i])) {
        const windowText = lines.slice(i, Math.min(lines.length, i + 5)).join('\n');
        if (/size\s*:\s*256\b/.test(windowText)) {
          hits.push({
            ruleId: 'ZC-P1-CERTMANAGER-P256',
            line: i + 1,
            excerpt: redactLineExcerpt(lines[i] + ' (size: 256)'),
          });
        }
      }
    }
  }

  return hits;
}
