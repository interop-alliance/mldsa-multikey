/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import {
  ALGORITHM,
  MULTIBASE_BASE64URL_HEADER,
  MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER,
  MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER,
  MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER,
  MULTIKEY_CONTEXT_V1_URL
} from './constants.js'
import { base64url } from './baseX.js'
import { exportKeyAsJwk, importKey } from './mldsa.js'
import type {
  ImportedKeyPair,
  MldsaAlgorithm,
  MldsaJwk,
  MldsaPublicKey,
  MldsaSecretKey,
  SerializedMultikey
} from './types.js'
import {
  getAlgorithmFromPublicMultikey,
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
 * @returns {Promise<SerializedMultikey>} The serialized key pair.
 */
export async function exportKeyPair(
  {
    keyPair,
    secretKey,
    publicKey,
    includeContext
  }: {
    keyPair: Partial<ImportedKeyPair>
    secretKey?: boolean
    publicKey?: boolean
    includeContext?: boolean
  } = {} as never
): Promise<SerializedMultikey> {
  if (!(publicKey || secretKey)) {
    throw new TypeError(
      'Export requires specifying either "publicKey" or "secretKey".'
    )
  }

  const exported: SerializedMultikey = {}
  if (includeContext) {
    exported['@context'] = MULTIKEY_CONTEXT_V1_URL
  }
  exported.id = keyPair.id
  exported.type = 'Multikey'
  exported.controller = keyPair.controller

  if (publicKey) {
    const jwk = exportKeyAsJwk({ key: keyPair.publicKey as MldsaPublicKey })
    exported.publicKeyMultibase = toPublicKeyMultibase({ jwk })
  }

  if (secretKey && keyPair.secretKey) {
    exported.secretKeyMultibase = secretKeyToMultibase({
      key: keyPair.secretKey
    })
  }

  return exported
}

/**
 * Imports a key pair from a serialized Multikey.
 *
 * @param options {SerializedMultikey} The serialized key pair.
 * @param [options.id] {string} The key id.
 * @param [options.controller] {string} The key controller.
 * @param [options.secretKeyMultibase] {string} The multibase secret key seed.
 * @param options.publicKeyMultibase {string} The multibase public key.
 * @returns {Promise<ImportedKeyPair>} The imported key pair.
 */
export async function importKeyPair({
  id,
  controller,
  secretKeyMultibase,
  publicKeyMultibase
}: SerializedMultikey): Promise<ImportedKeyPair> {
  if (!publicKeyMultibase) {
    throw new TypeError('The "publicKeyMultibase" property is required.')
  }

  const keyPair = { id, controller } as ImportedKeyPair

  // import public key
  if (!(
    typeof publicKeyMultibase === 'string' &&
    publicKeyMultibase[0] === MULTIBASE_BASE64URL_HEADER
  )) {
    throw new TypeError(
      '"publicKeyMultibase" must be a multibase, base64url-encoded string.'
    )
  }
  const publicMultikey = base64url.decode(publicKeyMultibase.slice(1))

  // check multikey header for a known ML-DSA value
  const isKnownHeader =
    (publicMultikey[0] === MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER[0] &&
      publicMultikey[1] === MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER[1]) ||
    (publicMultikey[0] === MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER[0] &&
      publicMultikey[1] === MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER[1]) ||
    (publicMultikey[0] === MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER[0] &&
      publicMultikey[1] === MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER[1])
  if (!isKnownHeader) {
    throw new TypeError('Unsupported public key multikey header.')
  }
  const rawPublicKey = publicMultikey.subarray(2)

  const algorithm = getAlgorithmFromPublicMultikey({ publicMultikey })
  keyPair.publicKey = await importKey({
    format: 'raw-public',
    keyData: rawPublicKey,
    algorithm
  })

  // import secret key (always seed format)
  if (secretKeyMultibase) {
    if (!(
      typeof secretKeyMultibase === 'string' &&
      secretKeyMultibase[0] === MULTIBASE_BASE64URL_HEADER
    )) {
      throw new TypeError(
        '"secretKeyMultibase" must be a multibase, base64url-encoded string.'
      )
    }
    const secretMultikey = base64url.decode(secretKeyMultibase.slice(1))

    _ensureMultikeyHeadersMatch({ secretMultikey, publicMultikey })

    // strip 2-byte header to get seed bytes, then expand
    keyPair.secretKey = await importKey({
      format: 'raw-seed',
      keyData: secretMultikey.subarray(2),
      algorithm
    })
  }

  return keyPair
}

/**
 * Gets the raw public key bytes from a JWK.
 *
 * @param options {object}
 * @param options.jwk {MldsaJwk} The JWK with the "AKP" key type.
 * @returns {Uint8Array} The raw public key bytes.
 */
export function toPublicKeyBytes(
  { jwk }: { jwk: MldsaJwk } = {} as never
): Uint8Array {
  if (jwk?.kty !== 'AKP') {
    throw new TypeError('"jwk.kty" must be "AKP".')
  }
  return base64url.decode(jwk.pub as string)
}

/**
 * Encodes the public key of a JWK as a multibase Multikey string.
 *
 * @param options {object}
 * @param options.jwk {MldsaJwk} The JWK with the "AKP" key type.
 * @returns {string} The base64url multibase-encoded public key.
 */
export function toPublicKeyMultibase(
  { jwk }: { jwk: MldsaJwk } = {} as never
): string {
  if (jwk?.kty !== 'AKP') {
    throw new TypeError('"jwk.kty" must be "AKP".')
  }
  const algorithm = _algorithmFromAlg(jwk.alg)
  const publicKey = base64url.decode(jwk.pub as string)
  const multikey = new Uint8Array(2 + publicKey.length)
  setPublicKeyHeader({ algorithm, buffer: multikey })
  multikey.set(publicKey, 2)
  return MULTIBASE_BASE64URL_HEADER + base64url.encode(multikey)
}

/**
 * Encodes a secret key as a multibase Multikey string using the seed format.
 *
 * @param options {object}
 * @param options.key {MldsaSecretKey} The secret key.
 * @returns {string} The base64url multibase-encoded secret key seed.
 */
export function secretKeyToMultibase(
  { key }: { key: MldsaSecretKey } = {} as never
): string {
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
 * @param options.publicMultikey {Uint8Array} The multicodec-prefixed public
 *   key.
 * @returns {void}
 */
function _ensureMultikeyHeadersMatch({
  secretMultikey,
  publicMultikey
}: {
  secretMultikey: Uint8Array
  publicMultikey: Uint8Array
}): void {
  const publicKeyAlgorithm = getAlgorithmFromPublicMultikey({ publicMultikey })
  const secretKeyAlgorithm = getAlgorithmFromSecretMultikey({ secretMultikey })
  if (publicKeyAlgorithm !== secretKeyAlgorithm) {
    throw new Error(
      `Public key algorithm ('${publicKeyAlgorithm}') ` +
        `does not match secret key algorithm ('${secretKeyAlgorithm}').`
    )
  }
}

/**
 * Maps a JWK `alg` string to the matching ALGORITHM constant.
 *
 * @param alg {string | undefined} The JWK `alg` value.
 * @returns {MldsaAlgorithm} The ML-DSA parameter set name.
 */
function _algorithmFromAlg(alg: string | undefined): MldsaAlgorithm {
  if (alg === ALGORITHM.MLDSA44) {
    return ALGORITHM.MLDSA44
  }
  if (alg === ALGORITHM.MLDSA65) {
    return ALGORITHM.MLDSA65
  }
  if (alg === ALGORITHM.MLDSA87) {
    return ALGORITHM.MLDSA87
  }
  throw new TypeError(`Unsupported JWK alg "${alg}".`)
}
