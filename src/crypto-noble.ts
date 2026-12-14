/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
/**
 * ML-DSA primitives implemented in JavaScript with `@noble/post-quantum`.
 * Used directly in Node.js, and as the fallback in browsers that have no
 * native ML-DSA support.
 */
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { ALGORITHM } from './constants.js'
import type { MldsaPublicKey, MldsaSecretKey } from './types.js'

/**
 * A `@noble/post-quantum` ML-DSA implementation.
 */
type MldsaImpl = typeof ml_dsa44

/**
 * Maps each algorithm name to its noble implementation.
 */
const ALGORITHM_MAP = new Map<string, MldsaImpl>([
  [ALGORITHM.MLDSA44, ml_dsa44],
  [ALGORITHM.MLDSA65, ml_dsa65],
  [ALGORITHM.MLDSA87, ml_dsa87]
])

/**
 * Caches the expanded secret key bytes, computed once per secret key object.
 */
const EXPANDED_KEYS = new WeakMap<MldsaSecretKey, Uint8Array>()

/**
 * Derives the raw public key bytes from a secret key. Also caches the expanded
 * secret key, so that signing does not run the key generation again.
 *
 * @param options {object}
 * @param options.secretKey {MldsaSecretKey} The secret key that holds the seed.
 * @returns {Promise<Uint8Array>} The raw public key bytes.
 */
export async function derivePublicKey({
  secretKey
}: {
  secretKey: MldsaSecretKey
}): Promise<Uint8Array> {
  const impl = _getImpl(secretKey.algorithm)
  const keys = impl.keygen(secretKey._seedBytes)
  EXPANDED_KEYS.set(secretKey, keys.secretKey)
  return keys.publicKey
}

/**
 * Signs data using ML-DSA.
 *
 * @param options {object}
 * @param options.secretKey {MldsaSecretKey} The secret key to sign with.
 * @param options.data {Uint8Array} The data to sign.
 * @returns {Promise<Uint8Array>} The signature bytes.
 */
export async function sign({
  secretKey,
  data
}: {
  secretKey: MldsaSecretKey
  data: Uint8Array
}): Promise<Uint8Array> {
  const impl = _getImpl(secretKey.algorithm)
  let expanded = EXPANDED_KEYS.get(secretKey)
  if (!expanded) {
    expanded = impl.keygen(secretKey._seedBytes).secretKey
    EXPANDED_KEYS.set(secretKey, expanded)
  }
  return impl.sign(data, expanded)
}

/**
 * Verifies a signature over data using ML-DSA. Resolves to `false` if the
 * verification throws.
 *
 * @param options {object}
 * @param options.publicKey {MldsaPublicKey} The public key to verify with.
 * @param options.signature {Uint8Array} The signature bytes.
 * @param options.data {Uint8Array} The data that was signed.
 * @returns {Promise<boolean>} Whether the signature is valid.
 */
export async function verify({
  publicKey,
  signature,
  data
}: {
  publicKey: MldsaPublicKey
  signature: Uint8Array
  data: Uint8Array
}): Promise<boolean> {
  const impl = _getImpl(publicKey.algorithm)
  try {
    return impl.verify(signature, data, publicKey._keyBytes)
  } catch {
    return false
  }
}

/**
 * Looks up the noble implementation for an algorithm.
 *
 * @param algorithm {string} The ML-DSA parameter set name.
 * @returns {MldsaImpl} The noble implementation.
 */
function _getImpl(algorithm: string): MldsaImpl {
  const impl = ALGORITHM_MAP.get(algorithm)
  if (!impl) {
    throw new TypeError(`Unsupported algorithm "${algorithm}".`)
  }
  return impl
}
