/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import { ALGORITHM } from './constants.js'
import { base64url } from './baseX.js'
import {
  derivePublicKey,
  sign as signBytes,
  verify as verifyBytes
} from './crypto.js'
import type {
  MldsaAlgorithm,
  MldsaJwk,
  MldsaKey,
  MldsaPublicKey,
  MldsaSecretKey
} from './types.js'

/**
 * The supported algorithm names.
 */
const ALGORITHMS: string[] = Object.values(ALGORITHM)

/**
 * The length of an ML-DSA secret key seed, in bytes.
 */
const SEED_BYTE_LENGTH = 32

/**
 * The length of a raw ML-DSA public key for each parameter set, in bytes.
 */
const PUBLIC_KEY_BYTE_LENGTHS: Record<MldsaAlgorithm, number> = {
  [ALGORITHM.MLDSA44]: 1312,
  [ALGORITHM.MLDSA65]: 1952,
  [ALGORITHM.MLDSA87]: 2592
}

/**
 * Generates a new ML-DSA key pair from a random 32-byte seed.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @returns {Promise<{ publicKey: MldsaPublicKey, secretKey: MldsaSecretKey }>}
 *   The generated key pair.
 */
export async function generateKey(
  { algorithm }: { algorithm: MldsaAlgorithm } = {} as never
): Promise<{
  publicKey: MldsaPublicKey
  secretKey: MldsaSecretKey
}> {
  _assertAlgorithm(algorithm)
  const seed = globalThis.crypto.getRandomValues(
    new Uint8Array(SEED_BYTE_LENGTH)
  )
  const pubBytes = await derivePublicKey({ algorithm, seed })
  return {
    publicKey: {
      type: 'public',
      algorithm,
      _keyBytes: pubBytes
    },
    secretKey: {
      type: 'private',
      algorithm,
      _seedBytes: seed
    }
  }
}

/**
 * Signs data using ML-DSA.
 *
 * @param options {object}
 * @param options.secretKey {MldsaSecretKey} The secret key to sign with.
 * @param options.data {Uint8Array} The data to sign.
 * @returns {Promise<Uint8Array>} The signature bytes.
 */
export async function sign(
  {
    secretKey,
    data
  }: { secretKey: MldsaSecretKey; data: Uint8Array } = {} as never
): Promise<Uint8Array> {
  if (!(data instanceof Uint8Array)) {
    throw new TypeError('"data" must be a Uint8Array.')
  }
  _assertKey(secretKey, 'private')
  _assertAlgorithm(secretKey.algorithm)
  return signBytes({ secretKey, data })
}

/**
 * Verifies a signature over data using ML-DSA.
 *
 * @param options {object}
 * @param options.publicKey {MldsaPublicKey} The public key to verify with.
 * @param options.signature {Uint8Array} The signature bytes.
 * @param options.data {Uint8Array} The data that was signed.
 * @returns {Promise<boolean>} Whether the signature is valid.
 */
export async function verify(
  {
    publicKey,
    signature,
    data
  }: {
    publicKey: MldsaPublicKey
    signature: Uint8Array
    data: Uint8Array
  } = {} as never
): Promise<boolean> {
  if (!(data instanceof Uint8Array)) {
    throw new TypeError('"data" must be a Uint8Array.')
  }
  if (!(signature instanceof Uint8Array)) {
    throw new TypeError('"signature" must be a Uint8Array.')
  }
  _assertKey(publicKey, 'public')
  _assertAlgorithm(publicKey.algorithm)
  return verifyBytes({ publicKey, signature, data })
}

/**
 * Imports key material as a key object. The material is raw public key bytes,
 * a raw 32-byte seed, or a JWK.
 *
 * @param options {object}
 * @param options.format {'raw-public' | 'raw-seed' | 'jwk'} The key format.
 * @param options.keyData {Uint8Array | MldsaJwk} The key material.
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @returns {Promise<MldsaKey>} A public key for `raw-public`, a secret key for
 *   `raw-seed`, and either kind for `jwk`.
 */
export function importKey(options: {
  format: 'raw-public'
  keyData: Uint8Array
  algorithm: MldsaAlgorithm
}): Promise<MldsaPublicKey>
export function importKey(options: {
  format: 'raw-seed'
  keyData: Uint8Array
  algorithm: MldsaAlgorithm
}): Promise<MldsaSecretKey>
export function importKey(options: {
  format: 'jwk'
  keyData: MldsaJwk
  algorithm: MldsaAlgorithm
}): Promise<MldsaKey>
export async function importKey(
  {
    format,
    keyData,
    algorithm
  }: {
    format: string
    keyData: Uint8Array | MldsaJwk
    algorithm: MldsaAlgorithm
  } = {} as never
): Promise<MldsaKey> {
  _assertAlgorithm(algorithm)

  if (format === 'raw-public') {
    if (!(keyData instanceof Uint8Array)) {
      throw new TypeError('"keyData" must be a Uint8Array.')
    }
    _assertPublicKeyLength({ algorithm, keyBytes: keyData })
    return {
      type: 'public',
      algorithm,
      _keyBytes: keyData
    }
  }

  if (format === 'raw-seed') {
    if (!(keyData instanceof Uint8Array)) {
      throw new TypeError('"keyData" must be a Uint8Array.')
    }
    _assertSeed(keyData)
    return {
      type: 'private',
      algorithm,
      _seedBytes: keyData
    }
  }

  if (format === 'jwk') {
    return _importJwk({ jwk: keyData as MldsaJwk, algorithm })
  }

  throw new TypeError(`Unsupported key format "${format}".`)
}

/**
 * Exports a key to JWK format.
 *
 * @param options {object}
 * @param options.key {MldsaKey} The key to export.
 * @returns {MldsaJwk} The JWK.
 */
export function exportKeyAsJwk(
  { key }: { key: MldsaKey } = {} as never
): MldsaJwk {
  const jwk: MldsaJwk = {
    kty: 'AKP',
    alg: key.algorithm,
    key_ops: key.type === 'public' ? ['verify'] : ['sign'],
    ext: true
  }
  if (key.type === 'public') {
    jwk.pub = base64url.encode(key._keyBytes)
  } else {
    jwk.priv = base64url.encode(key._seedBytes)
  }
  return jwk
}

/**
 * Asserts that an algorithm name is supported.
 *
 * @param algorithm {string} The ML-DSA parameter set name.
 * @returns {void}
 */
function _assertAlgorithm(algorithm: string): void {
  if (!ALGORITHMS.includes(algorithm)) {
    throw new TypeError(`Unsupported algorithm "${algorithm}".`)
  }
}

/**
 * Asserts that a seed has the required length.
 *
 * @param seed {Uint8Array} The seed bytes.
 * @returns {void}
 */
function _assertSeed(seed: Uint8Array): void {
  if (seed.length !== SEED_BYTE_LENGTH) {
    throw new TypeError(`Secret key seed must be ${SEED_BYTE_LENGTH} bytes.`)
  }
}

/**
 * Asserts that raw public key bytes have the length required by the parameter
 * set.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @param options.keyBytes {Uint8Array} The raw public key bytes.
 * @returns {void}
 */
function _assertPublicKeyLength({
  algorithm,
  keyBytes
}: {
  algorithm: MldsaAlgorithm
  keyBytes: Uint8Array
}): void {
  const expectedLength = PUBLIC_KEY_BYTE_LENGTHS[algorithm]
  if (keyBytes.length !== expectedLength) {
    throw new TypeError(
      `${algorithm} public key must be ${expectedLength} bytes.`
    )
  }
}

/**
 * Asserts that a value is a key object of the expected type.
 *
 * @param key {MldsaKey} The key to check.
 * @param expectedType {string} The expected key type, `public` or `private`.
 * @returns {void}
 */
function _assertKey(key: MldsaKey, expectedType: string): void {
  if (!key || typeof key !== 'object') {
    throw new TypeError('Invalid key.')
  }
  if (key.type !== expectedType) {
    throw new TypeError(`Expected a ${expectedType} key.`)
  }
}

/**
 * Imports a JWK-formatted key per webcryptomldsa spec Section 7.4.4.
 *
 * @param options {object}
 * @param options.jwk {MldsaJwk} The JWK with the "AKP" key type.
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @returns {Promise<MldsaKey>} A secret key if the JWK has `priv`, otherwise a
 *   public key.
 */
async function _importJwk({
  jwk,
  algorithm
}: {
  jwk: MldsaJwk
  algorithm: MldsaAlgorithm
}): Promise<MldsaKey> {
  if (jwk.kty !== 'AKP') {
    throw new TypeError(`JWK "kty" must be "AKP", got "${jwk.kty}".`)
  }
  if (jwk.alg && jwk.alg !== algorithm) {
    throw new TypeError(`JWK "alg" must be "${algorithm}", got "${jwk.alg}".`)
  }

  if (jwk.priv !== undefined) {
    const seedBytes = base64url.decode(jwk.priv)
    _assertSeed(seedBytes)
    if (jwk.pub) {
      const derivedPub = await derivePublicKey({ algorithm, seed: seedBytes })
      const suppliedPub = base64url.decode(jwk.pub)
      if (
        suppliedPub.length !== derivedPub.length ||
        !suppliedPub.every((b, i) => b === derivedPub[i])
      ) {
        throw new TypeError(
          'JWK "pub" does not match public key derived from "priv".'
        )
      }
    }
    return {
      type: 'private',
      algorithm,
      _seedBytes: seedBytes
    }
  }

  if (!jwk.pub) {
    throw new TypeError('JWK missing "pub" field.')
  }
  const keyBytes = base64url.decode(jwk.pub)
  _assertPublicKeyLength({ algorithm, keyBytes })
  return {
    type: 'public',
    algorithm,
    _keyBytes: keyBytes
  }
}
