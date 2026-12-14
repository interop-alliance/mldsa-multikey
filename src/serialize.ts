/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import {
  MULTIBASE_BASE64URL_HEADER,
  MULTIKEY_CONTEXT_V1_URL,
  MULTIKEY_TYPE,
  isSupportedAlgorithm
} from './constants.js'
import { base64url, decodeMultibase } from './baseX.js'
import {
  assertKeyPairMatch,
  importKey,
  publicKeyFromSecretKey
} from './mldsa.js'
import type { IPublicJWK, ISecretJWK } from '@interop/data-integrity-core'
import type {
  ImportedKeyPair,
  KeyDocument,
  MldsaAlgorithm,
  MldsaJwk,
  MldsaMultikeyDocument,
  MldsaPublicKey,
  MldsaSecretKey
} from './types.js'
import {
  findAlgorithmByHeader,
  getAlgorithmFromSecretMultikey,
  setPublicKeyHeader,
  setSecretKeySeedHeader
} from './helpers.js'

/**
 * Exports a key pair as a serialized Multikey.
 *
 * @param options {object}
 * @param options.keyPair {Partial<ImportedKeyPair>} The key pair to export.
 * @param [options.secretKey] {boolean} Whether to include the secret key.
 * @param [options.publicKey] {boolean} Whether to include the public key.
 * @param [options.includeContext] {boolean} Whether to include `@context`.
 * @returns {Promise<MldsaMultikeyDocument>} The serialized key pair.
 */
export async function exportKeyPair({
  keyPair,
  secretKey,
  publicKey,
  includeContext
}: {
  keyPair: Partial<ImportedKeyPair>
  secretKey?: boolean
  publicKey?: boolean
  includeContext?: boolean
}): Promise<MldsaMultikeyDocument> {
  if (!(publicKey || secretKey)) {
    throw new TypeError(
      'Export requires specifying either "publicKey" or "secretKey".'
    )
  }

  const exported: KeyDocument = {}
  if (includeContext) {
    exported['@context'] = MULTIKEY_CONTEXT_V1_URL
  }
  exported.id = keyPair.id
  exported.type = MULTIKEY_TYPE
  exported.controller = keyPair.controller
  if (keyPair.revoked !== undefined) {
    exported.revoked = keyPair.revoked
  }

  if (publicKey) {
    exported.publicKeyMultibase = publicKeyToMultibase({
      key: keyPair.publicKey as MldsaPublicKey
    })
  }

  if (secretKey && keyPair.secretKey) {
    exported.secretSeedMultibase = secretKeyToMultibase({
      key: keyPair.secretKey
    })
  }

  // callers request the public key by default, so `publicKeyMultibase` is set
  return exported as MldsaMultikeyDocument
}

/**
 * Imports a key pair from a serialized Multikey.
 *
 * @param options {KeyDocument} The serialized key pair.
 * @param [options.id] {string} The key id.
 * @param [options.controller] {string} The key controller.
 * @param [options.revoked] {string} The timestamp of when the key was revoked.
 * @param [options.secretSeedMultibase] {string} The multibase secret key seed.
 * @param [options.secretKeyMultibase] {string} The multibase expanded secret
 *   key. It is ignored when a seed is given, and rejected otherwise.
 * @param options.publicKeyMultibase {string} The multibase public key.
 * @returns {Promise<ImportedKeyPair>} The imported key pair.
 */
export async function importKeyPair({
  id,
  controller,
  revoked,
  secretSeedMultibase,
  secretKeyMultibase,
  publicKeyMultibase
}: KeyDocument): Promise<ImportedKeyPair> {
  if (!publicKeyMultibase) {
    throw new TypeError('The "publicKeyMultibase" property is required.')
  }

  const keyPair = { id, controller } as ImportedKeyPair
  if (revoked !== undefined) {
    keyPair.revoked = revoked
  }

  // import public key, which may use any supported multibase encoding
  const publicMultikey = decodeMultibase({
    multibase: publicKeyMultibase,
    name: 'publicKeyMultibase'
  })

  // check multikey header for a known ML-DSA value
  const algorithm = findAlgorithmByHeader({
    multikey: publicMultikey,
    header: 'publicKeyHeader'
  })
  if (!algorithm) {
    throw new TypeError('Unsupported public key multikey header.')
  }
  const rawPublicKey = publicMultikey.subarray(2)

  keyPair.publicKey = await importKey({
    format: 'raw-public',
    keyData: rawPublicKey,
    algorithm
  })

  // the expanded secret key cannot be turned back into a seed
  if (!secretSeedMultibase && secretKeyMultibase) {
    throw new TypeError(
      'An expanded "secretKeyMultibase" is not supported. ' +
        'Use "secretSeedMultibase".'
    )
  }

  // import secret key (always seed format)
  if (secretSeedMultibase) {
    const secretMultikey = decodeMultibase({
      multibase: secretSeedMultibase,
      name: 'secretSeedMultibase'
    })

    _ensureMultikeyHeadersMatch({
      secretMultikey,
      publicKeyAlgorithm: algorithm
    })

    // strip 2-byte header to get seed bytes, then expand
    keyPair.secretKey = await importKey({
      format: 'raw-seed',
      keyData: secretMultikey.subarray(2),
      algorithm
    })
    await assertKeyPairMatch(keyPair as Required<ImportedKeyPair>)
  }

  return keyPair
}

/**
 * Asserts that a JWK has the "AKP" key type and a supported ML-DSA algorithm.
 * Throws if it does not.
 *
 * @param jwk {IPublicJWK | ISecretJWK | MldsaJwk} The JWK to check.
 * @returns {void}
 */
export function assertMldsaJwk(
  jwk: IPublicJWK | ISecretJWK | MldsaJwk
): asserts jwk is MldsaJwk & { alg: MldsaAlgorithm } {
  if (jwk?.kty !== 'AKP') {
    throw new TypeError('"jwk.kty" must be "AKP".')
  }
  if (!isSupportedAlgorithm(jwk.alg)) {
    throw new TypeError(`Unsupported JWK alg "${jwk.alg}".`)
  }
}

/**
 * Imports the public key of a JWK. If the JWK has only `priv`, the public key
 * is derived from the seed.
 *
 * @param options {object}
 * @param options.jwk {MldsaJwk} The JWK with the "AKP" key type.
 * @returns {Promise<MldsaPublicKey>} The public key.
 */
export async function publicKeyFromJwk({
  jwk
}: {
  jwk: MldsaJwk
}): Promise<MldsaPublicKey> {
  assertMldsaJwk(jwk)
  if (!jwk.pub) {
    if (jwk.priv === undefined) {
      throw new TypeError('JWK missing "pub" field.')
    }
    const secretKey = (await importKey({
      format: 'jwk',
      keyData: jwk,
      algorithm: jwk.alg
    })) as MldsaSecretKey
    return publicKeyFromSecretKey({ secretKey })
  }
  return importKey({
    format: 'raw-public',
    keyData: base64url.decode(jwk.pub),
    algorithm: jwk.alg
  })
}

/**
 * Encodes a public key as a multibase Multikey string.
 *
 * @param options {object}
 * @param options.key {MldsaPublicKey} The public key.
 * @returns {string} The base64url multibase-encoded public key.
 */
export function publicKeyToMultibase({ key }: { key: MldsaPublicKey }): string {
  const multikey = new Uint8Array(2 + key._keyBytes.length)
  setPublicKeyHeader({ algorithm: key.algorithm, buffer: multikey })
  multikey.set(key._keyBytes, 2)
  return MULTIBASE_BASE64URL_HEADER + base64url.encode(multikey)
}

/**
 * Encodes a secret key as a multibase Multikey string using the seed format.
 *
 * @param options {object}
 * @param options.key {MldsaSecretKey} The secret key.
 * @returns {string} The base64url multibase-encoded secret key seed.
 */
export function secretKeyToMultibase({ key }: { key: MldsaSecretKey }): string {
  const { algorithm } = key
  const multikey = new Uint8Array(2 + key._seedBytes.length)
  setSecretKeySeedHeader({ algorithm, buffer: multikey })
  multikey.set(key._seedBytes, 2)
  return MULTIBASE_BASE64URL_HEADER + base64url.encode(multikey)
}

/**
 * Ensures that the public and secret key headers belong to the same algorithm.
 * Throws if they do not.
 *
 * @param options {object}
 * @param options.secretMultikey {Uint8Array} The multicodec-prefixed secret
 *   key.
 * @param options.publicKeyAlgorithm {MldsaAlgorithm} The algorithm of the
 *   public key.
 * @returns {void}
 */
function _ensureMultikeyHeadersMatch({
  secretMultikey,
  publicKeyAlgorithm
}: {
  secretMultikey: Uint8Array
  publicKeyAlgorithm: MldsaAlgorithm
}): void {
  const secretKeyAlgorithm = getAlgorithmFromSecretMultikey({ secretMultikey })
  if (publicKeyAlgorithm !== secretKeyAlgorithm) {
    throw new Error(
      `Public key algorithm ('${publicKeyAlgorithm}') ` +
        `does not match secret key algorithm ('${secretKeyAlgorithm}').`
    )
  }
}
