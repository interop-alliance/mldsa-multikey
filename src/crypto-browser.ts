/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
/**
 * ML-DSA primitives for browsers. Uses the native WebCrypto implementation
 * when the browser has one. Otherwise it loads the JavaScript implementation
 * on demand.
 */
import type { MldsaAlgorithm, MldsaPublicKey, MldsaSecretKey } from './types.js'

/**
 * ML-DSA additions to WebCrypto that the DOM typings do not cover yet.
 */
interface MldsaSubtleCrypto {
  importKey(
    format: 'raw-public' | 'raw-seed',
    keyData: Uint8Array,
    algorithm: { name: MldsaAlgorithm },
    extractable: boolean,
    keyUsages: KeyUsage[]
  ): Promise<CryptoKey>
  exportKey(format: 'raw-public', key: CryptoKey): Promise<ArrayBuffer>
  getPublicKey(key: CryptoKey, keyUsages: KeyUsage[]): Promise<CryptoKey>
  sign(
    algorithm: { name: MldsaAlgorithm },
    key: CryptoKey,
    data: Uint8Array
  ): Promise<ArrayBuffer>
  verify(
    algorithm: { name: MldsaAlgorithm },
    key: CryptoKey,
    signature: Uint8Array,
    data: Uint8Array
  ): Promise<boolean>
}

/**
 * Caches the result of the native support check for each algorithm.
 */
const NATIVE_SUPPORT = new Map<MldsaAlgorithm, Promise<boolean>>()

/**
 * Caches native secret keys, imported once per key object.
 */
const SECRET_CRYPTO_KEYS = new WeakMap<MldsaSecretKey, Promise<CryptoKey>>()
/**
 * Caches native public keys, imported once per key object.
 */
const PUBLIC_CRYPTO_KEYS = new WeakMap<MldsaPublicKey, Promise<CryptoKey>>()

/**
 * Reports whether the browser natively supports the given ML-DSA algorithm.
 * The check runs once per algorithm and the result is cached.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @returns {Promise<boolean>} Whether native support is available.
 */
export function isNativeSupported({
  algorithm
}: {
  algorithm: MldsaAlgorithm
}): Promise<boolean> {
  let supported = NATIVE_SUPPORT.get(algorithm)
  if (!supported) {
    supported = _checkNativeSupport({ algorithm })
    NATIVE_SUPPORT.set(algorithm, supported)
  }
  return supported
}

/**
 * Derives the raw public key bytes from a 32-byte seed. Uses native WebCrypto
 * when available, and the JavaScript fallback otherwise.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @param options.seed {Uint8Array} The 32-byte seed.
 * @returns {Promise<Uint8Array>} The raw public key bytes.
 */
export async function derivePublicKey({
  algorithm,
  seed
}: {
  algorithm: MldsaAlgorithm
  seed: Uint8Array
}): Promise<Uint8Array> {
  if (!(await isNativeSupported({ algorithm }))) {
    const noble = await _loadNoble()
    return noble.derivePublicKey({ algorithm, seed })
  }
  return _nativeDerivePublicKey({ algorithm, seed })
}

/**
 * Signs data using ML-DSA. Uses native WebCrypto when available, and the
 * JavaScript fallback otherwise.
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
  const { algorithm } = secretKey
  if (!(await isNativeSupported({ algorithm }))) {
    const noble = await _loadNoble()
    return noble.sign({ secretKey, data })
  }
  let cryptoKey = SECRET_CRYPTO_KEYS.get(secretKey)
  if (!cryptoKey) {
    cryptoKey = _subtle().importKey(
      'raw-seed',
      secretKey._seedBytes,
      { name: algorithm },
      false,
      ['sign']
    )
    SECRET_CRYPTO_KEYS.set(secretKey, cryptoKey)
  }
  const signature = await _subtle().sign(
    { name: algorithm },
    await cryptoKey,
    data
  )
  return new Uint8Array(signature)
}

/**
 * Verifies a signature over data using ML-DSA. Uses native WebCrypto when
 * available, and the JavaScript fallback otherwise. Resolves to `false` if the
 * native verification throws.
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
  const { algorithm } = publicKey
  if (!(await isNativeSupported({ algorithm }))) {
    const noble = await _loadNoble()
    return noble.verify({ publicKey, signature, data })
  }
  try {
    let cryptoKey = PUBLIC_CRYPTO_KEYS.get(publicKey)
    if (!cryptoKey) {
      cryptoKey = _subtle().importKey(
        'raw-public',
        publicKey._keyBytes,
        { name: algorithm },
        true,
        ['verify']
      )
      PUBLIC_CRYPTO_KEYS.set(publicKey, cryptoKey)
    }
    return await _subtle().verify(
      { name: algorithm },
      await cryptoKey,
      signature,
      data
    )
  } catch {
    return false
  }
}

/**
 * Returns the WebCrypto `subtle` object, typed with the ML-DSA additions.
 *
 * @returns {MldsaSubtleCrypto} The `SubtleCrypto` instance.
 */
function _subtle(): MldsaSubtleCrypto {
  return globalThis.crypto.subtle as unknown as MldsaSubtleCrypto
}

/**
 * Loads the JavaScript implementation on demand, so that bundlers can split it
 * out of the main chunk.
 *
 * @returns {Promise<typeof import('./crypto-noble.js')>} The noble backend
 *   module.
 */
function _loadNoble(): Promise<typeof import('./crypto-noble.js')> {
  return import('./crypto-noble.js')
}

/**
 * Derives the raw public key bytes from a 32-byte seed using native WebCrypto.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @param options.seed {Uint8Array} The 32-byte seed.
 * @returns {Promise<Uint8Array>} The raw public key bytes.
 */
async function _nativeDerivePublicKey({
  algorithm,
  seed
}: {
  algorithm: MldsaAlgorithm
  seed: Uint8Array
}): Promise<Uint8Array> {
  const subtle = _subtle()
  const privateKey = await subtle.importKey(
    'raw-seed',
    seed,
    { name: algorithm },
    false,
    ['sign']
  )
  const publicKey = await subtle.getPublicKey(privateKey, ['verify'])
  return new Uint8Array(await subtle.exportKey('raw-public', publicKey))
}

/**
 * Checks for native ML-DSA support. Runs a full derive, sign and verify round
 * trip, since the presence of the WebCrypto methods alone does not show that
 * ML-DSA is implemented.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @returns {Promise<boolean>} Whether native support is available.
 */
async function _checkNativeSupport({
  algorithm
}: {
  algorithm: MldsaAlgorithm
}): Promise<boolean> {
  const subtle = globalThis.crypto?.subtle as unknown as
    MldsaSubtleCrypto | undefined
  if (typeof subtle?.getPublicKey !== 'function') {
    return false
  }
  try {
    const privateKey = await subtle.importKey(
      'raw-seed',
      new Uint8Array(32),
      { name: algorithm },
      false,
      ['sign']
    )
    const publicKey = await subtle.getPublicKey(privateKey, ['verify'])
    const data = new Uint8Array(1)
    const signature = await subtle.sign({ name: algorithm }, privateKey, data)
    return await subtle.verify(
      { name: algorithm },
      publicKey,
      new Uint8Array(signature),
      data
    )
  } catch {
    return false
  }
}
