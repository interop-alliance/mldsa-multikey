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

// generates ML-DSA key pair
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

// imports ML-DSA key pair from JSON Multikey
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

// imports key pair from JWK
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

// converts key pair to JWK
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

// raw import from publicKey bytes and optional secretKey seed bytes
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

// augments key pair with useful metadata and utilities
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
      if (secretKey) {
        // the 32-byte seed, as accepted by `fromRaw()`
        result.secretKey = new Uint8Array(
          (keyPair.secretKey as MldsaSecretKey)._seedBytes
        )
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

// checks if key pair is in Multikey format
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
