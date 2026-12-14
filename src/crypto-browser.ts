/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
/**
 * ML-DSA primitives for browsers. Uses the native WebCrypto implementation
 * when the browser has one. Otherwise it loads the JavaScript implementation
 * on demand.
 */
import type { MldsaAlgorithm, MldsaPublicKey, MldsaSecretKey } from './types.js'

// ML-DSA additions to WebCrypto that the DOM typings do not cover yet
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

// Result of the native support check, per algorithm
const NATIVE_SUPPORT = new Map<MldsaAlgorithm, Promise<boolean>>()

// Native keys, imported once per key object
const SECRET_CRYPTO_KEYS = new WeakMap<MldsaSecretKey, Promise<CryptoKey>>()
const PUBLIC_CRYPTO_KEYS = new WeakMap<MldsaPublicKey, Promise<CryptoKey>>()

// Reports whether the browser natively supports the given ML-DSA algorithm.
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

// Derives the raw public key bytes from a 32-byte seed.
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

// Signs data using ML-DSA.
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

function _subtle(): MldsaSubtleCrypto {
  return globalThis.crypto.subtle as unknown as MldsaSubtleCrypto
}

// Loaded on demand so that bundlers can split it out of the main chunk.
function _loadNoble(): Promise<typeof import('./crypto-noble.js')> {
  return import('./crypto-noble.js')
}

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

// Runs a full derive + sign + verify round trip, since the presence of the
// WebCrypto methods alone does not show that ML-DSA is implemented.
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
