/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import { MLDSA_PARAMS, isSupportedAlgorithm } from './constants.js'
import { base64url } from './baseX.js'
import { equalBytes } from '@noble/post-quantum/utils.js'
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
 * The length of an ML-DSA secret key seed, in bytes.
 */
const SEED_BYTE_LENGTH = 32

/**
 * Generates a new ML-DSA key pair from a 32-byte seed. The seed is random
 * unless one is given.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @param [options.seed] {Uint8Array} The 32-byte secret key seed to generate
 *   the key pair from.
 * @returns {Promise<{ publicKey: MldsaPublicKey, secretKey: MldsaSecretKey }>}
 *   The generated key pair.
 */
export async function generateKey({
  algorithm,
  seed: seedInput
}: {
  algorithm: MldsaAlgorithm
  seed?: Uint8Array
}): Promise<{
  publicKey: MldsaPublicKey
  secretKey: MldsaSecretKey
}> {
  _assertAlgorithm(algorithm)
  let seed: Uint8Array
  if (seedInput === undefined) {
    seed = globalThis.crypto.getRandomValues(new Uint8Array(SEED_BYTE_LENGTH))
  } else {
    if (!(seedInput instanceof Uint8Array)) {
      throw new TypeError('"seed" must be a Uint8Array.')
    }
    _assertSeed(seedInput)
    // the seed is copied, so that later changes to the input do not affect it
    seed = new Uint8Array(seedInput)
  }
  const secretKey: MldsaSecretKey = {
    type: 'private',
    algorithm,
    _seedBytes: seed
  }
  // deriving from the key object lets the backend cache its work for signing
  const publicKey: MldsaPublicKey = {
    type: 'public',
    algorithm,
    _keyBytes: await derivePublicKey({ secretKey })
  }
  return { publicKey, secretKey }
}

/**
 * Derives the public key that belongs to a secret key.
 *
 * @param options {object}
 * @param options.secretKey {MldsaSecretKey} The secret key.
 * @returns {Promise<MldsaPublicKey>} The derived public key.
 */
export async function publicKeyFromSecretKey({
  secretKey
}: {
  secretKey: MldsaSecretKey
}): Promise<MldsaPublicKey> {
  return {
    type: 'public',
    algorithm: secretKey.algorithm,
    _keyBytes: await derivePublicKey({ secretKey })
  }
}

/**
 * Asserts that a public key is the one derived from a secret key. Throws if it
 * is not.
 *
 * @param options {object}
 * @param options.publicKey {MldsaPublicKey} The public key to check.
 * @param options.secretKey {MldsaSecretKey} The secret key.
 * @returns {Promise<void>} Resolves if the keys belong together.
 */
export async function assertKeyPairMatch({
  publicKey,
  secretKey
}: {
  publicKey: MldsaPublicKey
  secretKey: MldsaSecretKey
}): Promise<void> {
  const derivedKeyBytes = await derivePublicKey({ secretKey })
  if (!equalBytes(publicKey._keyBytes, derivedKeyBytes)) {
    throw new TypeError(
      'Public key does not match the public key derived from the secret key.'
    )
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
export async function sign({
  secretKey,
  data
}: {
  secretKey: MldsaSecretKey
  data: Uint8Array
}): Promise<Uint8Array> {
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
export async function verify({
  publicKey,
  signature,
  data
}: {
  publicKey: MldsaPublicKey
  signature: Uint8Array
  data: Uint8Array
}): Promise<boolean> {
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
export async function importKey({
  format,
  keyData,
  algorithm
}: {
  format: string
  keyData: Uint8Array | MldsaJwk
  algorithm: MldsaAlgorithm
}): Promise<MldsaKey> {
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
export function exportKeyAsJwk({ key }: { key: MldsaKey }): MldsaJwk {
  const { algorithm: alg } = key
  if (key.type === 'public') {
    return {
      kty: 'AKP',
      alg,
      key_ops: ['verify'],
      ext: true,
      pub: base64url.encode(key._keyBytes)
    }
  }
  return {
    kty: 'AKP',
    alg,
    key_ops: ['sign'],
    ext: true,
    priv: base64url.encode(key._seedBytes)
  }
}

/**
 * Asserts that an algorithm name is supported.
 *
 * @param algorithm {string} The ML-DSA parameter set name.
 * @returns {void}
 */
function _assertAlgorithm(algorithm: string): void {
  if (!isSupportedAlgorithm(algorithm)) {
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
  const expectedLength = MLDSA_PARAMS[algorithm].publicKeyLength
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
    const secretKey: MldsaSecretKey = {
      type: 'private',
      algorithm,
      _seedBytes: base64url.decode(jwk.priv)
    }
    _assertSeed(secretKey._seedBytes)
    if (jwk.pub) {
      const derivedPub = await derivePublicKey({ secretKey })
      const suppliedPub = base64url.decode(jwk.pub)
      if (!equalBytes(suppliedPub, derivedPub)) {
        throw new TypeError(
          'JWK "pub" does not match public key derived from "priv".'
        )
      }
    }
    return secretKey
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
