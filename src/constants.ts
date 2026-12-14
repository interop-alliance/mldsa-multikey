/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import type { MldsaAlgorithm } from './types.js'

/**
 * Names of the supported ML-DSA parameter sets, as used by WebCrypto.
 */
export const ALGORITHM = {
  MLDSA44: 'ML-DSA-44',
  MLDSA65: 'ML-DSA-65',
  MLDSA87: 'ML-DSA-87'
} as const

/**
 * URL of the Multikey JSON-LD context, version 1.
 */
export const MULTIKEY_CONTEXT_V1_URL = 'https://w3id.org/security/multikey/v1'

/**
 * The `type` value of a serialized Multikey.
 */
export const MULTIKEY_TYPE = 'Multikey'

/**
 * Multibase header for base58btc-encoded strings.
 */
export const MULTIBASE_BASE58_HEADER = 'z'

/**
 * Multibase header for base64url-encoded strings.
 */
export const MULTIBASE_BASE64URL_HEADER = 'u'

/**
 * Multicodec header for an ML-DSA-44 public key.
 * It is the `mldsa-44-pub` code (0x1210), varint-encoded as [0x90, 0x24].
 */
export const MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER = new Uint8Array([0x90, 0x24])

/**
 * Multicodec header for an ML-DSA-65 public key.
 * It is the `mldsa-65-pub` code (0x1211), varint-encoded as [0x91, 0x24].
 */
export const MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER = new Uint8Array([0x91, 0x24])

/**
 * Multicodec header for an ML-DSA-87 public key.
 * It is the `mldsa-87-pub` code (0x1212), varint-encoded as [0x92, 0x24].
 */
export const MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER = new Uint8Array([0x92, 0x24])

/**
 * Multicodec header for an ML-DSA-44 32-byte private key seed.
 * It is the `mldsa-44-priv-seed` code (0x131a), varint-encoded as [0x9a, 0x26].
 */
export const MULTICODEC_MLDSA44_SECRET_KEY_SEED_HEADER = new Uint8Array([
  0x9a, 0x26
])

/**
 * Multicodec header for an ML-DSA-65 32-byte private key seed.
 * It is the `mldsa-65-priv-seed` code (0x131b), varint-encoded as [0x9b, 0x26].
 */
export const MULTICODEC_MLDSA65_SECRET_KEY_SEED_HEADER = new Uint8Array([
  0x9b, 0x26
])

/**
 * Multicodec header for an ML-DSA-87 32-byte private key seed.
 * It is the `mldsa-87-priv-seed` code (0x131c), varint-encoded as [0x9c, 0x26].
 */
export const MULTICODEC_MLDSA87_SECRET_KEY_SEED_HEADER = new Uint8Array([
  0x9c, 0x26
])

/**
 * The multicodec headers and raw public key length, in bytes, of each ML-DSA
 * parameter set.
 */
export const MLDSA_PARAMS: Record<
  MldsaAlgorithm,
  {
    publicKeyHeader: Uint8Array
    secretKeySeedHeader: Uint8Array
    publicKeyLength: number
  }
> = {
  [ALGORITHM.MLDSA44]: {
    publicKeyHeader: MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER,
    secretKeySeedHeader: MULTICODEC_MLDSA44_SECRET_KEY_SEED_HEADER,
    publicKeyLength: 1312
  },
  [ALGORITHM.MLDSA65]: {
    publicKeyHeader: MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER,
    secretKeySeedHeader: MULTICODEC_MLDSA65_SECRET_KEY_SEED_HEADER,
    publicKeyLength: 1952
  },
  [ALGORITHM.MLDSA87]: {
    publicKeyHeader: MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER,
    secretKeySeedHeader: MULTICODEC_MLDSA87_SECRET_KEY_SEED_HEADER,
    publicKeyLength: 2592
  }
}

/**
 * Reports whether a value is the name of a supported ML-DSA parameter set.
 *
 * @param algorithm {string | undefined} The value to check.
 * @returns {boolean} Whether the value is a supported algorithm name.
 */
export function isSupportedAlgorithm(
  algorithm: string | undefined
): algorithm is MldsaAlgorithm {
  return algorithm !== undefined && Object.hasOwn(MLDSA_PARAMS, algorithm)
}
