/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import {
  ALGORITHM,
  MLDSA_PARAMS,
  MULTIBASE_BASE58_HEADER,
  MULTIBASE_BASE64URL_HEADER,
  isSupportedAlgorithm
} from './constants.js'
import { base58btc as base58, base64url } from './baseX.js'
import { sha256 } from '@noble/hashes/sha2.js'
import type { MldsaAlgorithm } from './types.js'

/**
 * Finds the algorithm whose multicodec header matches the first two bytes of a
 * Multikey.
 *
 * @param options {object}
 * @param options.multikey {Uint8Array} The multicodec-prefixed key.
 * @param options.header {'publicKeyHeader' | 'secretKeySeedHeader'} The kind
 *   of header to match.
 * @returns {MldsaAlgorithm | undefined} The ML-DSA parameter set name, or
 *   `undefined` if no header matches.
 */
export function findAlgorithmByHeader({
  multikey,
  header
}: {
  multikey: Uint8Array
  header: 'publicKeyHeader' | 'secretKeySeedHeader'
}): MldsaAlgorithm | undefined {
  return Object.values(ALGORITHM).find(algorithm => {
    const expected = MLDSA_PARAMS[algorithm][header]
    return multikey[0] === expected[0] && multikey[1] === expected[1]
  })
}

/**
 * Gets the algorithm name from the header bytes of a public Multikey.
 *
 * @param options {object}
 * @param options.publicMultikey {Uint8Array} The multicodec-prefixed public
 *   key.
 * @returns {MldsaAlgorithm} The ML-DSA parameter set name.
 */
export function getAlgorithmFromPublicMultikey({
  publicMultikey
}: {
  publicMultikey: Uint8Array
}): MldsaAlgorithm {
  const algorithm = findAlgorithmByHeader({
    multikey: publicMultikey,
    header: 'publicKeyHeader'
  })
  if (!algorithm) {
    throw new TypeError('Unsupported public multikey header.')
  }
  return algorithm
}

/**
 * Gets the algorithm name from the header bytes of a secret Multikey.
 *
 * @param options {object}
 * @param options.secretMultikey {Uint8Array} The multicodec-prefixed secret key
 *   seed.
 * @returns {MldsaAlgorithm} The ML-DSA parameter set name.
 */
export function getAlgorithmFromSecretMultikey({
  secretMultikey
}: {
  secretMultikey: Uint8Array
}): MldsaAlgorithm {
  const algorithm = findAlgorithmByHeader({
    multikey: secretMultikey,
    header: 'secretKeySeedHeader'
  })
  if (!algorithm) {
    throw new TypeError('Unsupported secret multikey header.')
  }
  return algorithm
}

/**
 * Writes the multicodec secret key seed header for an algorithm into a buffer.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @param options.buffer {Uint8Array} The buffer that receives the header bytes.
 * @returns {void}
 */
export function setSecretKeySeedHeader({
  algorithm,
  buffer
}: {
  algorithm: MldsaAlgorithm
  buffer: Uint8Array
}): void {
  if (!isSupportedAlgorithm(algorithm)) {
    throw new TypeError(`Unsupported algorithm "${algorithm}".`)
  }
  buffer.set(MLDSA_PARAMS[algorithm].secretKeySeedHeader)
}

/**
 * Creates a key id fragment from a base64url multibase-encoded public key.
 * The fragment is a base58btc-encoded multihash.
 *
 * @param options {object}
 * @param options.publicKeyMultibase {string} The multibase-encoded Multikey
 *   public key.
 * @returns {string} The key id fragment.
 */
export function publicKeyMultibaseToKeyId({
  publicKeyMultibase
}: {
  publicKeyMultibase: string
}): string {
  // strip multibase header and decode to get multicodec-prefixed key bytes
  if (publicKeyMultibase[0] !== MULTIBASE_BASE64URL_HEADER) {
    throw new TypeError(
      '"publicKeyMultibase" must use the base64url multibase encoding.'
    )
  }
  const multikey = base64url.decode(publicKeyMultibase.slice(1))
  // strip 2-byte multicodec header to get raw public key bytes
  const publicKeyBytes = multikey.subarray(2)
  return publicKeyBytesToKeyId({ publicKeyBytes })
}

/**
 * Creates a key id fragment from raw public key bytes. The fragment is a
 * base58btc-encoded SHA-256 multihash, which uses the 0x12 multihash header.
 *
 * @param options {object}
 * @param options.publicKeyBytes {Uint8Array} The raw public key bytes.
 * @returns {string} The key id fragment.
 */
export function publicKeyBytesToKeyId({
  publicKeyBytes
}: {
  publicKeyBytes: Uint8Array
}): string {
  const digest = sha256(publicKeyBytes)
  const multihash = new Uint8Array(2 + digest.length)
  multihash[0] = 0x12
  multihash[1] = 0x20
  multihash.set(digest, 2)
  return MULTIBASE_BASE58_HEADER + base58.encode(multihash)
}

/**
 * Writes the multicodec public key header for an algorithm into a buffer.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @param options.buffer {Uint8Array} The buffer that receives the header bytes.
 * @returns {void}
 */
export function setPublicKeyHeader({
  algorithm,
  buffer
}: {
  algorithm: MldsaAlgorithm
  buffer: Uint8Array
}): void {
  if (!isSupportedAlgorithm(algorithm)) {
    throw new TypeError(`Unsupported algorithm "${algorithm}".`)
  }
  buffer.set(MLDSA_PARAMS[algorithm].publicKeyHeader)
}
