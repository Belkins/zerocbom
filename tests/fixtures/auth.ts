export const JWT_SIGN_CONFIG = {
  algorithm: 'ES256',
  fallbackAlgorithm: 'EdDSA',
  interimStopgap: 'ES384',
};

export const CRYPTO_CONFIG = {
  pairingCurve: 'BLS12-381',
  weakKey: 'RSA_1024',
  stopgapRsa: 'RSA_3072',
  safeCipher: 'AES-256-GCM',
  safeStream: 'ChaCha20-Poly1305',
  bareKeyGen: "generateKeyPairSync('ed25519')",
};
