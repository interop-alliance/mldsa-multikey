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
import type { MldsaAlgorithm, MldsaPublicKey, MldsaSecretKey } from './types.js'

type MldsaImpl = typeof ml_dsa44

// Maps algorithm name to noble implementation
const ALGORITHM_MAP = new Map<string, { impl: MldsaImpl }>([
  [ALGORITHM.MLDSA44, { impl: ml_dsa44 }],
  [ALGORITHM.MLDSA65, { impl: ml_dsa65 }],
  [ALGORITHM.MLDSA87, { impl: ml_dsa87 }]
])

// Expanded secret key bytes, computed once per secret key object
const EXPANDED_KEYS = new WeakMap<MldsaSecretKey, Uint8Array>()

// Derives the raw public key bytes from a 32-byte seed.
export async function derivePublicKey({
  algorithm,
  seed
}: {
  algorithm: MldsaAlgorithm
  seed: Uint8Array
}): Promise<Uint8Array> {
  const { impl } = _getImpl(algorithm)
  return impl.keygen(seed).publicKey
}

// Signs data using ML-DSA.
export async function sign({
  secretKey,
  data
}: {
  secretKey: MldsaSecretKey
  data: Uint8Array
}): Promise<Uint8Array> {
  const { impl } = _getImpl(secretKey.algorithm)
  let expanded = EXPANDED_KEYS.get(secretKey)
  if (!expanded) {
    expanded = impl.keygen(secretKey._seedBytes).secretKey
    EXPANDED_KEYS.set(secretKey, expanded)
  }
  return impl.sign(data, expanded)
}

// Verifies a signature over data using ML-DSA.
export async function verify({
  publicKey,
  signature,
  data
}: {
  publicKey: MldsaPublicKey
  signature: Uint8Array
  data: Uint8Array
}): Promise<boolean> {
  const { impl } = _getImpl(publicKey.algorithm)
  try {
    return impl.verify(signature, data, publicKey._keyBytes)
  } catch {
    return false
  }
}

function _getImpl(algorithm: string): { impl: MldsaImpl } {
  const entry = ALGORITHM_MAP.get(algorithm)
  if (!entry) {
    throw new TypeError(`Unsupported algorithm "${algorithm}".`)
  }
  return entry
}
