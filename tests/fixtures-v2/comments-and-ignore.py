# Python comments mentioning legacy crypto MUST be ignored:
# RSA_1024 ECC_NIST_P256 BLS12-381 ELBSecurityPolicy-2016-08
import hashlib

# zerocbom-ignore
LEGACY_DOC_TEST = "RSA_1024"

digest = hashlib.sha256(b"hello").hexdigest()
