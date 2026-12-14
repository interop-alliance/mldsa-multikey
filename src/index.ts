/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import {
  ALGORITHM,
  isSupportedAlgorithm,
  MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER,
  MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER,
  MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER,
  MULTIKEY_CONTEXT_V1_URL,
  MULTIKEY_TYPE
} from './constants.js'
import { createSigner, createVerifier } from './factory.js'
import {
  assertKeyPairMatch,
  exportKeyAsJwk,
  generateKey,
  importKey
} from './mldsa.js'
import {
  assertMldsaJwk,
  exportKeyPair,
  importKeyPair,
  publicKeyFromJwk,
  publicKeyToMultibase,
  secretKeyToMultibase
} from './serialize.js'
import { decodeMultibase } from './baseX.js'
import { equalBytes } from '@noble/post-quantum/utils.js'
import { publicKeyMultibaseToKeyId } from './helpers.js'
import { toMultikey } from './translators.js'
import type {
  IKeyPair,
  IMultikeyDocument,
  IPublicKey,
  IVerificationResult
} from '@interop/data-integrity-core'
import type {
  ImportedKeyPair,
  KeyDocument,
  KeyPairExportOptions,
  MldsaAlgorithm,
  MldsaJwk,
  MldsaKeyPair,
  MldsaSecretKey,
  RawKeyExport
} from './types.js'

export {
  ALGORITHM,
  isSupportedAlgorithm,
  MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER,
  MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER,
  MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER,
  publicKeyMultibaseToKeyId
}

/**
 * The prefix of a did:key identifier.
 */
const DID_KEY_PREFIX = 'did:key:'

/**
 * The fragment of the verification method id of an ML-DSA did:key. The did:key
 * already holds the whole public key, so the fragment does not repeat it.
 */
const DID_KEY_FRAGMENT = 'vm'

export type {
  ImportedKeyPair,
  KeyPairExportOptions,
  MldsaAlgorithm,
  MldsaJwk,
  MldsaKey,
  MldsaKeyPair,
  MldsaPublicKey,
  MldsaSecretKey,
  RawKeyExport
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
 * @param [options.seed] {Uint8Array} The 32-byte secret key seed to generate
 *   the key pair from. Random if omitted. It is used directly as the FIPS 204
 *   key generation seed, and the same bytes serve every parameter set. Do not
 *   reuse one seed across parameter sets or algorithms. Derive a separate seed
 *   for each. The `@interop` did CLI shows caller-side derivation (HKDF-SHA256
 *   per algorithm).
 * @returns {Promise<MldsaKeyPair>} The generated key pair.
 */
export async function generate({
  id,
  controller,
  algorithm = ALGORITHM.MLDSA44,
  seed
}: {
  id?: string
  controller?: string
  algorithm?: MldsaAlgorithm
  seed?: Uint8Array
} = {}): Promise<MldsaKeyPair> {
  const keyPair = await generateKey({ algorithm, seed })
  return _fromKeys({ id, controller, ...keyPair })
}

/**
 * Imports an ML-DSA key pair from a JSON Multikey.
 *
 * @param [options] {object}
 * @param [options.key] {IKeyPair | IPublicKey | KeyDocument} The Multikey, or
 *   a key with a `publicKeyJwk`.
 * @returns {Promise<MldsaKeyPair>} The imported key pair.
 */
export async function from({
  key
}: {
  key?: IKeyPair | IPublicKey | KeyDocument
} = {}): Promise<MldsaKeyPair> {
  let multikey: KeyDocument = { ...key }
  if (multikey.type !== MULTIKEY_TYPE) {
    // attempt loading from JWK if `publicKeyJwk` is present
    const { publicKeyJwk } = multikey
    if (publicKeyJwk) {
      assertMldsaJwk(publicKeyJwk)
      let id
      let controller
      let revoked
      if (multikey.type === 'JsonWebKey') {
        ;({ id, controller, revoked } = multikey)
      }
      return fromJwk({
        jwk: publicKeyJwk,
        secretKey: false,
        id,
        controller,
        revoked
      })
    }
    if (multikey.type) {
      multikey = await toMultikey({ keyPair: multikey })
      return _createKeyPairInterface({ keyPair: multikey })
    }
  }
  if (!multikey.type) {
    multikey.type = MULTIKEY_TYPE
  }
  if (!multikey['@context']) {
    multikey['@context'] = MULTIKEY_CONTEXT_V1_URL
  }

  if (multikey.controller && !multikey.id) {
    multikey.id = _deriveKeyId({
      controller: multikey.controller,
      publicKeyMultibase: multikey.publicKeyMultibase as string
    })
  }

  _assertMultikey(multikey)
  return _createKeyPairInterface({ keyPair: multikey })
}

/**
 * The key pair suite contract that a did:key driver registers, such as with
 * `use({ keyPairClass })` of `@interop/did-method-key`. It covers all three
 * ML-DSA parameter sets.
 */
export const MldsaKeyPairClass = {
  // The base64url multibase prefixes of the ML-DSA-44, ML-DSA-65 and ML-DSA-87
  // public keys, in that order. The two multicodec header bytes fix only the
  // first two base64url characters after the `u`.
  multibaseHeaders: ['ukC', 'ukS', 'uki'],
  /**
   * Imports a public key pair from a `publicKeyMultibase` value.
   *
   * @param options {object}
   * @param options.publicKeyMultibase {string} The multibase-encoded Multikey
   *   public key.
   * @returns {Promise<MldsaKeyPair>} The imported key pair.
   */
  async from({
    publicKeyMultibase
  }: {
    publicKeyMultibase: string
  }): Promise<MldsaKeyPair> {
    return from({ key: { publicKeyMultibase } })
  },
  generate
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
 * @param [options.revoked] {string} The timestamp of when the key was revoked.
 * @returns {Promise<MldsaKeyPair>} The imported key pair.
 */
export async function fromJwk({
  jwk,
  secretKey = false,
  id,
  controller,
  revoked
}: {
  jwk: MldsaJwk
  secretKey?: boolean
  id?: string
  controller?: string
  revoked?: string
}): Promise<MldsaKeyPair> {
  const publicKey = await publicKeyFromJwk({ jwk })
  const keyPair: ImportedKeyPair = {
    id: typeof id === 'string' ? id : undefined,
    controller: typeof controller === 'string' ? controller : undefined,
    publicKey
  }
  if (typeof revoked === 'string') {
    keyPair.revoked = revoked
  }
  if (secretKey && jwk.priv) {
    // a JWK with `priv` imports as a secret key
    keyPair.secretKey = (await importKey({
      format: 'jwk',
      keyData: jwk,
      algorithm: publicKey.algorithm
    })) as MldsaSecretKey
  }
  return _fromKeys(keyPair)
}

/**
 * Converts a key pair to a JWK.
 *
 * @param options {object}
 * @param options.keyPair {ImportedKeyPair | IMultikeyDocument} The key pair.
 * @param [options.secretKey] {boolean} Whether to include the secret key, if
 *   the key pair has one.
 * @returns {Promise<MldsaJwk>} The JWK.
 */
export async function toJwk({
  keyPair: keyPairInput,
  secretKey = false
}: {
  keyPair: ImportedKeyPair | IMultikeyDocument
  secretKey?: boolean
}): Promise<MldsaJwk> {
  const keyPair = await _ensureImported(keyPairInput)
  if (secretKey && keyPair.secretKey) {
    // include pub (public key bytes) alongside priv (seed) for a complete JWK
    const jwk = exportKeyAsJwk({ key: keyPair.secretKey })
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
export async function fromRaw({
  algorithm = ALGORITHM.MLDSA44,
  secretKey,
  publicKey
}: {
  algorithm?: MldsaAlgorithm
  secretKey?: Uint8Array
  publicKey: Uint8Array
}): Promise<MldsaKeyPair> {
  if (secretKey && !(secretKey instanceof Uint8Array)) {
    throw new TypeError('"secretKey" must be a Uint8Array.')
  }
  if (!(publicKey instanceof Uint8Array)) {
    throw new TypeError('"publicKey" must be a Uint8Array.')
  }
  // the keys are copied, so that later changes to the input do not affect them
  const keyPair: ImportedKeyPair = {
    publicKey: await importKey({
      format: 'raw-public',
      keyData: new Uint8Array(publicKey),
      algorithm
    })
  }
  if (secretKey) {
    // secretKey must be the 32-byte seed
    keyPair.secretKey = await importKey({
      format: 'raw-seed',
      keyData: new Uint8Array(secretKey),
      algorithm
    })
    await assertKeyPairMatch(keyPair as Required<ImportedKeyPair>)
  }
  return _fromKeys(keyPair)
}

/**
 * Creates a key pair interface from imported keys. Derives the key id from the
 * controller and public key if a controller is given without an id.
 *
 * @param keyPair {ImportedKeyPair} The imported key pair.
 * @returns {Promise<MldsaKeyPair>} The augmented key pair.
 */
async function _fromKeys(keyPair: ImportedKeyPair): Promise<MldsaKeyPair> {
  let { id } = keyPair
  if (keyPair.controller && !id) {
    id = _deriveKeyId({
      controller: keyPair.controller,
      publicKeyMultibase: publicKeyToMultibase({ key: keyPair.publicKey })
    })
  }
  return _createKeyPairInterface({ keyPair: { ...keyPair, id } })
}

/**
 * Derives a key id from a controller and a public key. If the controller is
 * the key's own did:key, in any supported multibase encoding, the fragment is
 * `vm`. Otherwise the fragment is a base58btc-encoded SHA-256 multihash of the
 * public key.
 *
 * @param options {object}
 * @param options.controller {string} The key controller.
 * @param options.publicKeyMultibase {string} The multibase-encoded Multikey
 *   public key.
 * @returns {string} The key id.
 */
function _deriveKeyId({
  controller,
  publicKeyMultibase
}: {
  controller: string
  publicKeyMultibase: string
}): string {
  if (_isOwnDidKey({ controller, publicKeyMultibase })) {
    return `${controller}#${DID_KEY_FRAGMENT}`
  }
  return `${controller}#${publicKeyMultibaseToKeyId({ publicKeyMultibase })}`
}

/**
 * Reports whether a controller is the did:key of a public key. The key bytes
 * are compared, so the did:key and the public key may use different multibase
 * encodings.
 *
 * @param options {object}
 * @param options.controller {string} The key controller.
 * @param options.publicKeyMultibase {string} The multibase-encoded Multikey
 *   public key.
 * @returns {boolean} Whether the controller is the key's own did:key.
 */
function _isOwnDidKey({
  controller,
  publicKeyMultibase
}: {
  controller: string
  publicKeyMultibase: string
}): boolean {
  if (!controller.startsWith(DID_KEY_PREFIX)) {
    return false
  }
  const publicMultikey = decodeMultibase({
    multibase: publicKeyMultibase,
    name: 'publicKeyMultibase'
  })
  let controllerMultikey
  try {
    controllerMultikey = decodeMultibase({
      multibase: controller.slice(DID_KEY_PREFIX.length),
      name: 'controller'
    })
  } catch {
    // a did:key that does not decode is not the did:key of this key
    return false
  }
  return equalBytes(controllerMultikey, publicMultikey)
}

/**
 * Augments a key pair with useful metadata and utilities.
 *
 * @param options {object}
 * @param options.keyPair {ImportedKeyPair | KeyDocument} The key pair.
 * @returns {Promise<MldsaKeyPair>} The augmented key pair.
 */
async function _createKeyPairInterface({
  keyPair: keyPairInput
}: {
  keyPair: ImportedKeyPair | KeyDocument
}): Promise<MldsaKeyPair> {
  let keyPair = await _ensureImported(keyPairInput)
  const exportFn = (async ({
    publicKey = true,
    secretKey = false,
    includeContext = true,
    raw = false
  }: KeyPairExportOptions = {}): Promise<RawKeyExport | IMultikeyDocument> => {
    if (raw) {
      const result: RawKeyExport = {}
      if (publicKey) {
        result.publicKey = new Uint8Array(keyPair.publicKey._keyBytes)
      }
      // as in the Multikey export, a missing secret key is left out
      if (secretKey && keyPair.secretKey) {
        // the 32-byte seed, as accepted by `fromRaw()`
        result.secretKey = new Uint8Array(keyPair.secretKey._seedBytes)
      }
      return result
    }
    return exportKeyPair({ keyPair, publicKey, secretKey, includeContext })
  }) as MldsaKeyPair['export']
  const keyPairInterface: MldsaKeyPair = {
    ...keyPair,
    publicKeyMultibase: publicKeyToMultibase({ key: keyPair.publicKey }),
    secretSeedMultibase:
      keyPair.secretKey && secretKeyToMultibase({ key: keyPair.secretKey }),
    didKeyFragment: DID_KEY_FRAGMENT,
    export: exportFn,
    signer() {
      const { id, secretKey } = keyPair
      if (!id) {
        throw new Error('A signer() requires a key id to be set.')
      }
      return createSigner({ id, secretKey })
    },
    // signs as the key's own did:key, whatever `id` the key pair carries
    didKeySigner() {
      const { secretKey } = keyPair
      const id = `${DID_KEY_PREFIX}${keyPairInterface.publicKeyMultibase}#${DID_KEY_FRAGMENT}`
      return createSigner({ id, secretKey })
    },
    verifier() {
      const { id, publicKey } = keyPair
      return createVerifier({ id, publicKey })
    },
    // for a Multikey, the fingerprint is the `publicKeyMultibase`
    fingerprint(): string {
      return keyPairInterface.publicKeyMultibase
    },
    verifyFingerprint({
      fingerprint
    }: {
      fingerprint: string
    }): IVerificationResult {
      return { verified: fingerprint === keyPairInterface.publicKeyMultibase }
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
 * Imports a key pair from a serialized Multikey, unless it is already imported.
 *
 * @param keyPair {ImportedKeyPair | KeyDocument} The key pair.
 * @returns {Promise<ImportedKeyPair>} The imported key pair.
 */
async function _ensureImported(
  keyPair: ImportedKeyPair | KeyDocument
): Promise<ImportedKeyPair> {
  if ((keyPair as ImportedKeyPair)?.publicKey?.algorithm) {
    return keyPair as ImportedKeyPair
  }
  return importKeyPair(keyPair as KeyDocument)
}

/**
 * Asserts that a key is in Multikey format. Throws if it is not.
 *
 * @param key {KeyDocument} The value to check.
 * @returns {void}
 */
function _assertMultikey(key: KeyDocument): void {
  if (!(key && typeof key === 'object')) {
    throw new TypeError('"key" must be an object.')
  }
  if (key.type !== MULTIKEY_TYPE) {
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
