/*
 * Multi-line block comment mentioning RSA_1024, BLS12-381, and ECC_NIST_P256
 * MUST NOT trigger any ZeroCBOM findings.
 */
import { createHash } from 'node:crypto';

// zerocbom-ignore: ZC-P0-ECC-P256
export const INTENTIONAL_FALLBACK = 'secp256r1';

export const SUPPRESSED_INLINE = 'RSA_1024'; // zerocbom-ignore

export const SAFE_KEM = 'X25519MLKEM768';
export const SAFE_SIG = 'ML-DSA-65';
export const SAFE_SLH = 'SLH-DSA-SHA2-128s';
export const SAFE_AEAD = 'AES-256-GCM';
export const SAFE_HASH = createHash('sha256');
