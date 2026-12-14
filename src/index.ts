/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import { ALGORITHM, MULTIKEY_CONTEXT_V1_URL } from './constants.js'
import { createSigner, createVerifier } from './factory.js'
import { exportKeyAsJwk, generateKey, importKey } from './mldsa.js'
import {
  exportKeyPair,
  importKeyPair,
  secretKeyToMultibase,
  toPublicKeyBytes,
  toPublicKeyMultibase
} from './serialize.js'
import { publicKeyBytesToKeyId, publicKeyMultibaseToKeyId } from './helpers.js'
import { toMultikey } from './translators.js'
import type {
  ImportedKeyPair,
  KeyPairExportOptions,
  MldsaAlgorithm,
  MldsaJwk,
  MldsaKeyPair,
  MldsaSecretKey,
  RawKeyExport,
  SerializedMultikey
} from './types.js'

export { ALGORITHM }

export type {
  ImportedKeyPair,
  KeyPairExportOptions,
  MldsaAlgorithm,
  MldsaJwk,
  MldsaKey,
  MldsaKeyPair,
  MldsaPublicKey,
  MldsaSecretKey,
  RawKeyExport,
  SerializedMultikey,
  Signer,
  Verifier
} from './types.js'

/**
 * Generates an ML-DSA key pair.
 *
 * @param [options] {object}
 * @param [options.id] {string} The key id. Derived from the controller and
 *   public key if omitted and a controller is given.
 * @param [options.controller] {string} The key controller.
 * @param [options.algorithm] {MldsaAlgorithm} The ML-DSA parameter set.
 *   Defaults to ML-DSA-44.
 * @returns {Promise<MldsaKeyPair>} The generated key pair.
 */
export async function generate({
  id,
  controller,
  algorithm = ALGORITHM.MLDSA44
}: {
  id?: string
  controller?: string
  algorithm?: MldsaAlgorithm
} = {}): Promise<MldsaKeyPair> {
  const keyPair = await generateKey({ algorithm })
  const keyPairInterface = await _createKeyPairInterface({ keyPair })
  await keyPairInterface.export({ publicKey: true })
  if (controller && !id) {
    const { publicKey: publicKeyBytes } = await keyPairInterface.export({
      publicKey: true,
      raw: true
    })
    id = `${controller}#${publicKeyBytesToKeyId({
      publicKeyBytes: publicKeyBytes as Uint8Array
    })}`
  }
  keyPairInterface.id = id
  keyPairInterface.controller = controller
  return keyPairInterface
}

/**
 * Imports an ML-DSA key pair from a JSON Multikey.
 *
 * @param [options] {object}
 * @param [options.key] {SerializedMultikey & { publicKeyJwk?: MldsaJwk }} The
 *   Multikey, or a key with a `publicKeyJwk`.
 * @returns {Promise<MldsaKeyPair>} The imported key pair.
 */
export async function from({
  key
}: {
  key?: SerializedMultikey & { publicKeyJwk?: MldsaJwk }
} = {}): Promise<MldsaKeyPair> {
  let multikey = { ...key }
  if (multikey.type !== 'Multikey') {
    // attempt loading from JWK if `publicKeyJwk` is present
    if (multikey.publicKeyJwk) {
      let id
      let controller
      if (multikey.type === 'JsonWebKey') {
        ;({ id, controller } = multikey)
      }
      return fromJwk({
        jwk: multikey.publicKeyJwk,
        secretKey: false,
        id,
        controller
      })
    }
    if (multikey.type) {
      multikey = await toMultikey({ keyPair: multikey })
      return _createKeyPairInterface({ keyPair: multikey })
    }
  }
  if (!multikey.type) {
    multikey.type = 'Multikey'
  }
  if (!multikey['@context']) {
    multikey['@context'] = MULTIKEY_CONTEXT_V1_URL
  }

  if (multikey.controller && !multikey.id) {
    multikey.id = `${multikey.controller}#${publicKeyMultibaseToKeyId({
      publicKeyMultibase: multikey.publicKeyMultibase as string
    })}`
  }

  _assertMultikey(multikey)
  return _createKeyPairInterface({ keyPair: multikey })
}

/**
 * Imports a key pair from a JWK.
 *
 * @param options {object}
 * @param options.jwk {MldsaJwk} The JWK with the "AKP" key type.
 * @param [options.secretKey] {boolean} Whether to import the secret key, if the
 *   JWK has one.
 * @param [options.id] {string} The key id.
 * @param [options.controller] {string} The key controller.
 * @returns {Promise<MldsaKeyPair>} The imported key pair.
 */
export async function fromJwk(
  {
    jwk,
    secretKey = false,
    id,
    controller
  }: {
    jwk: MldsaJwk
    secretKey?: boolean
    id?: string
    controller?: string
  } = {} as never
): Promise<MldsaKeyPair> {
  const algorithm = jwk.alg as MldsaAlgorithm
  const multikey: SerializedMultikey = {
    '@context': MULTIKEY_CONTEXT_V1_URL,
    type: 'Multikey',
    publicKeyMultibase: toPublicKeyMultibase({ jwk })
  }
  if (typeof id === 'string') {
    multikey.id = id
  }
  if (typeof controller === 'string') {
    multikey.controller = controller
  }
  if (secretKey && jwk.priv) {
    // import the JWK to get the expanded secret key bytes, then encode
    const key = await importKey({ format: 'jwk', keyData: jwk, algorithm })
    multikey.secretKeyMultibase = secretKeyToMultibase({
      key: key as MldsaSecretKey
    })
  }
  return from({ key: multikey })
}

/**
 * Converts a key pair to a JWK.
 *
 * @param options {object}
 * @param options.keyPair {ImportedKeyPair | SerializedMultikey} The key pair.
 * @param [options.secretKey] {boolean} Whether to include the secret key, if
 *   the key pair has one.
 * @returns {Promise<MldsaJwk>} The JWK.
 */
export async function toJwk(
  {
    keyPair: keyPairInput,
    secretKey = false
  }: {
    keyPair: ImportedKeyPair | SerializedMultikey
    secretKey?: boolean
  } = {} as never
): Promise<MldsaJwk> {
  let keyPair = keyPairInput as ImportedKeyPair
  if (!keyPair?.publicKey?.algorithm) {
    keyPair = await importKeyPair(keyPairInput as SerializedMultikey)
  }
  const useSecretKey = secretKey && !!keyPair.secretKey
  if (useSecretKey) {
    // include pub (public key bytes) alongside priv (seed) for a complete JWK
    const jwk = exportKeyAsJwk({ key: keyPair.secretKey as MldsaSecretKey })
    jwk.pub = exportKeyAsJwk({ key: keyPair.publicKey }).pub
    return jwk
  }
  return exportKeyAsJwk({ key: keyPair.publicKey })
}

/**
 * Imports a key pair from raw public key bytes and optional secret key seed
 * bytes.
 *
 * @param options {object}
 * @param [options.algorithm] {MldsaAlgorithm} The ML-DSA parameter set.
 *   Defaults to ML-DSA-44.
 * @param [options.secretKey] {Uint8Array} The 32-byte secret key seed.
 * @param options.publicKey {Uint8Array} The raw public key bytes.
 * @returns {Promise<MldsaKeyPair>} The imported key pair.
 */
export async function fromRaw(
  {
    algorithm = ALGORITHM.MLDSA44,
    secretKey,
    publicKey
  }: {
    algorithm?: MldsaAlgorithm
    secretKey?: Uint8Array
    publicKey: Uint8Array
  } = {} as never
): Promise<MldsaKeyPair> {
  if (secretKey && !(secretKey instanceof Uint8Array)) {
    throw new TypeError('"secretKey" must be a Uint8Array.')
  }
  if (!(publicKey instanceof Uint8Array)) {
    throw new TypeError('"publicKey" must be a Uint8Array.')
  }
  const pubKey = await importKey({
    format: 'raw-public',
    keyData: publicKey,
    algorithm
  })
  const multikey: SerializedMultikey = {
    '@context': MULTIKEY_CONTEXT_V1_URL,
    type: 'Multikey',
    publicKeyMultibase: toPublicKeyMultibase({
      jwk: exportKeyAsJwk({ key: pubKey })
    })
  }
  if (secretKey) {
    // secretKey must be the 32-byte seed
    const secKey = await importKey({
      format: 'raw-seed',
      keyData: secretKey,
      algorithm
    })
    multikey.secretKeyMultibase = secretKeyToMultibase({ key: secKey })
  }
  return from({ key: multikey })
}

/**
 * Augments a key pair with useful metadata and utilities.
 *
 * @param options {object}
 * @param options.keyPair {ImportedKeyPair | SerializedMultikey} The key pair.
 * @returns {Promise<MldsaKeyPair>} The augmented key pair.
 */
async function _createKeyPairInterface({
  keyPair: keyPairInput
}: {
  keyPair: ImportedKeyPair | SerializedMultikey
}): Promise<MldsaKeyPair> {
  let keyPair = keyPairInput as ImportedKeyPair
  if (!keyPair?.publicKey?.algorithm) {
    keyPair = await importKeyPair(keyPairInput as SerializedMultikey)
  }
  const exportFn = async ({
    publicKey = true,
    secretKey = false,
    includeContext = true,
    raw = false
  }: KeyPairExportOptions = {}): Promise<any> => {
    if (raw) {
      const result: RawKeyExport = {}
      if (publicKey) {
        const jwk = exportKeyAsJwk({ key: keyPair.publicKey })
        result.publicKey = toPublicKeyBytes({ jwk })
      }
      // as in the Multikey export, a missing secret key is left out
      if (secretKey && keyPair.secretKey) {
        // the 32-byte seed, as accepted by `fromRaw()`
        result.secretKey = new Uint8Array(keyPair.secretKey._seedBytes)
      }
      return result
    }
    return exportKeyPair({ keyPair, publicKey, secretKey, includeContext })
  }
  const { publicKeyMultibase, secretKeyMultibase } = await exportFn({
    publicKey: true,
    secretKey: true,
    includeContext: true
  })
  const keyPairInterface: MldsaKeyPair = {
    ...keyPair,
    publicKeyMultibase,
    secretKeyMultibase,
    export: exportFn,
    signer() {
      const { id, secretKey } = keyPair
      return createSigner({ id, secretKey })
    },
    verifier() {
      const { id, publicKey } = keyPair
      return createVerifier({ id, publicKey })
    },
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    async deriveSecret({ publicKey, remotePublicKey } = {}) {
      const error = Error('"keyAgreement" is not supported by ML-DSA.')
      error.name = 'NotSupportedError'
      throw error
    }
  }
  // the utilities above read `keyPair`, so it must refer to the interface
  keyPair = keyPairInterface

  return keyPairInterface
}

/**
 * Asserts that a key is in Multikey format. Throws if it is not.
 *
 * @param key {any} The value to check.
 * @returns {void}
 */
function _assertMultikey(key: any): void {
  if (!(key && typeof key === 'object')) {
    throw new TypeError('"key" must be an object.')
  }
  if (key.type !== 'Multikey') {
    throw new TypeError('"key" must be a Multikey with type "Multikey".')
  }
  if (!(
    key['@context'] === MULTIKEY_CONTEXT_V1_URL ||
    (Array.isArray(key['@context']) &&
      key['@context'].includes(MULTIKEY_CONTEXT_V1_URL))
  )) {
    throw new TypeError(
      '"key" must be a Multikey with context ' + `"${MULTIKEY_CONTEXT_V1_URL}".`
    )
  }
}
