/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import { base58, base64urlnopad as base64url } from '@scure/base'
import { beforeAll, expect, it } from 'vitest'
import * as MldsaMultikey from '../../src/index.js'
import type { ISigner, IVerifier } from '@interop/data-integrity-core'
import type {
  MldsaAlgorithm,
  MldsaKeyPair,
  MldsaMultikeyDocument
} from '../../src/index.js'
import { exportKeyPair } from '../../src/serialize.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { stringToUint8Array } from './text-encoder.js'

export function testSignVerify({
  id,
  serializedKeyPair
}: {
  id: string
  serializedKeyPair: MldsaMultikeyDocument
}) {
  let signer: ISigner
  let verifier: IVerifier
  beforeAll(async function () {
    const keyPair = await MldsaMultikey.from({
      key: {
        id,
        ...serializedKeyPair
      }
    })
    signer = keyPair.signer()
    verifier = keyPair.verifier()
  })
  it('should have correct id', function () {
    expect(signer).toHaveProperty('id', id)
    expect(verifier).toHaveProperty('id', id)
  })
  it('should sign & verify', async function () {
    const data = stringToUint8Array('test 1234')
    const signature = await signer.sign({ data })
    const result = await verifier.verify({ data, signature })
    expect(result).toBe(true)
  })

  it('has proper signature format', async function () {
    const data = stringToUint8Array('test 1234')
    const signature = await signer.sign({ data })
    expect(signature).toBeInstanceOf(Uint8Array)
  })

  it('fails if signing data is changed', async function () {
    const data = stringToUint8Array('test 1234')
    const signature = await signer.sign({ data })
    const changedData = stringToUint8Array('test 4321')
    const result = await verifier.verify({ data: changedData, signature })
    expect(result).toBe(false)
  })

  it('fails if signature has the wrong length', async function () {
    const data = stringToUint8Array('test 1234')
    const signature = await signer.sign({ data })
    const result = await verifier.verify({
      data,
      signature: signature.slice(1)
    })
    expect(result).toBe(false)
  })
}

export function testAlgorithm({
  serializedKeyPair,
  keyType
}: {
  serializedKeyPair: MldsaMultikeyDocument
  keyType: MldsaAlgorithm
}) {
  it('signer() instance should export proper algorithm', async () => {
    const keyPair = await MldsaMultikey.from({ key: serializedKeyPair })
    const signer = keyPair.signer()
    expect(signer.algorithm).toBe(keyType)
  })
  it('verifier() instance should export proper algorithm', async () => {
    const keyPair = await MldsaMultikey.from({ key: serializedKeyPair })
    const verifier = keyPair.verifier()
    expect(verifier.algorithm).toBe(keyType)
  })
}

/**
 * Public key multibase byte lengths for each ML-DSA parameter set.
 * Each length counts the 2-byte multicodec header and the key itself.
 */
const PUBLIC_KEY_BYTE_LENGTHS: Record<MldsaAlgorithm, number> = {
  'ML-DSA-44': 1314, // 2-byte header + 1312-byte key
  'ML-DSA-65': 1954, // 2-byte header + 1952-byte key
  'ML-DSA-87': 2594 // 2-byte header + 2592-byte key
}

export function testGenerate({
  keyType,
  // public key: 2-byte header + key
  publicKeyByteLength = PUBLIC_KEY_BYTE_LENGTHS[keyType] ?? 1314,
  // secret key multibase: 2-byte header + 32-byte seed
  secretKeyByteLength = 34
}: {
  keyType: MldsaAlgorithm
  publicKeyByteLength?: number
  secretKeyByteLength?: number
}) {
  it('should generate a key pair', async function () {
    let keyPair: MldsaKeyPair | undefined
    let err: unknown
    try {
      keyPair = await MldsaMultikey.generate({ algorithm: keyType })
    } catch (e) {
      err = e
    }
    expect(err == null).toBe(true)
    if (!keyPair) {
      throw new Error('Expected a key pair.')
    }
    expect(keyPair).toHaveProperty('publicKeyMultibase')
    expect(keyPair).toHaveProperty('secretSeedMultibase')
    expect(keyPair).toHaveProperty('publicKey')
    expect(keyPair.publicKey).toHaveProperty('algorithm')
    expect(keyPair).toHaveProperty('secretKey')
    expect(keyPair.secretKey).toHaveProperty('algorithm')
    expect(keyPair).toHaveProperty('export')
    expect(keyPair).toHaveProperty('signer')
    expect(keyPair).toHaveProperty('verifier')
    // keys use base64url multibase (u prefix)
    expect(keyPair.publicKeyMultibase[0]).toBe('u')
    const secretSeedMultibase = keyPair.secretSeedMultibase as string
    expect(secretSeedMultibase[0]).toBe('u')
    const publicKeyBytes = base64url.decode(keyPair.publicKeyMultibase.slice(1))
    const secretKeyBytes = base64url.decode(secretSeedMultibase.slice(1))
    expect(
      publicKeyBytes.length,
      `Expected publicKey byte length to be ${publicKeyByteLength}.`
    ).toBe(publicKeyByteLength)
    expect(
      secretKeyBytes.length,
      `Expected secretKey byte length to be ${secretKeyByteLength}.`
    ).toBe(secretKeyByteLength)
  })
}

export function testExport({ keyType }: { keyType: MldsaAlgorithm }) {
  it('should export id, type and key material', async () => {
    const keyPair = await MldsaMultikey.generate({
      id: 'urn:uuid:f6164de4-e7e9-4f1e-8ce1-e8023a77f626',
      controller: 'did:example:1234',
      algorithm: keyType
    })
    const keyPairExported = (await keyPair.export({
      publicKey: true,
      secretKey: true
    })) as MldsaMultikeyDocument

    const expectedProperties = [
      'id',
      'type',
      'controller',
      'publicKeyMultibase',
      'secretSeedMultibase'
    ] as const
    for (const property of expectedProperties) {
      expect(keyPairExported).toHaveProperty(property)
      expect(keyPairExported[property] != null).toBe(true)
    }

    expect(keyPairExported.controller).toBe('did:example:1234')
    expect(keyPairExported.type).toBe('Multikey')
    expect(keyPairExported.id).toBe(
      'urn:uuid:f6164de4-e7e9-4f1e-8ce1-e8023a77f626'
    )
  })

  it('should only export public key if specified', async () => {
    const keyPair = await MldsaMultikey.generate({
      id: 'urn:uuid:f6164de4-e7e9-4f1e-8ce1-e8023a77f626',
      algorithm: keyType
    })
    const keyPairExported = await keyPair.export({ publicKey: true })

    expect(keyPairExported).not.toHaveProperty('secretSeedMultibase')
    expect(keyPairExported).toHaveProperty('publicKeyMultibase')
    expect(keyPairExported).toHaveProperty(
      'id',
      'urn:uuid:f6164de4-e7e9-4f1e-8ce1-e8023a77f626'
    )
    expect(keyPairExported).toHaveProperty('type', 'Multikey')
  })

  it('should only export public key if no secret key available', async () => {
    const generated = await MldsaMultikey.generate({ algorithm: keyType })
    // simulate a key pair with only a public key
    const keyPairNoSecret = {
      publicKey: generated.publicKey
    }

    const keyPairExported = await exportKeyPair({
      keyPair: keyPairNoSecret,
      publicKey: true,
      secretKey: true,
      includeContext: true
    })

    expect(keyPairExported).not.toHaveProperty('secretSeedMultibase')
  })

  it('should export raw public key', async () => {
    const keyPair = await MldsaMultikey.generate({ algorithm: keyType })
    // decode multibase, strip 2-byte multicodec header to get raw key
    const expectedPublicKey = base64url
      .decode(keyPair.publicKeyMultibase.slice(1))
      .slice(2)
    const { publicKey } = await keyPair.export({ publicKey: true, raw: true })
    expect(expectedPublicKey).toEqual(publicKey)
  })

  it('should export raw secret key', async () => {
    const keyPair = await MldsaMultikey.generate({ algorithm: keyType })
    // raw export returns the 32-byte seed
    const { publicKey, secretKey } = await keyPair.export({
      publicKey: true,
      secretKey: true,
      raw: true
    })
    expect(secretKey?.length).toBe(32)
    // the seed round-trips through `fromRaw()`
    const imported = await MldsaMultikey.fromRaw({
      algorithm: keyType,
      publicKey: publicKey as Uint8Array,
      secretKey
    })
    expect(imported.secretSeedMultibase).toBe(keyPair.secretSeedMultibase)
  })
}

export function testFrom({
  serializedKeyPair,
  id
}: {
  serializedKeyPair: MldsaMultikeyDocument
  id: string
}) {
  it('should auto-set key.id based on controller', async () => {
    const publicKeyMultibase = serializedKeyPair.publicKeyMultibase as string
    const keyPair = await MldsaMultikey.from({ key: serializedKeyPair })
    _ensurePublicKeyEncoding({ keyPair, publicKeyMultibase })
    expect(keyPair.id).toBe(id)
  })
  it('should round-trip load exported keys', async () => {
    const keyPair = await MldsaMultikey.generate({
      id: 'urn:uuid:f6164de4-e7e9-4f1e-8ce1-e8023a77f626'
    })
    const keyPairExported = await keyPair.export({
      publicKey: true,
      secretKey: true
    })
    const keyPairImported = await MldsaMultikey.from({ key: keyPairExported })

    expect(
      await keyPairImported.export({ publicKey: true, secretKey: true })
    ).toEqual(keyPairExported)
  })

  it('should import with `@context` array', async () => {
    const keyPair = await MldsaMultikey.generate({
      id: 'urn:uuid:f6164de4-e7e9-4f1e-8ce1-e8023a77f626'
    })
    const keyPairExported = await keyPair.export({
      publicKey: true,
      secretKey: true
    })
    const keyPairImported = await MldsaMultikey.from({
      key: {
        ...keyPairExported,
        '@context': [{}, keyPairExported['@context'] as string]
      }
    })

    expect(
      await keyPairImported.export({ publicKey: true, secretKey: true })
    ).toEqual(keyPairExported)
  })
  it('should load `publicKeyJwk`', async () => {
    const keyPair = await MldsaMultikey.generate({
      id: 'urn:uuid:f6164de4-e7e9-4f1e-8ce1-e8023a77f626'
    })
    const jwk1 = await MldsaMultikey.toJwk({ keyPair })
    expect(jwk1.priv == null).toBe(true)
    const keyPairImported1 = await MldsaMultikey.from({
      key: { publicKeyJwk: jwk1 }
    })
    const keyPairImported2 = await MldsaMultikey.from({
      key: {
        type: 'JsonWebKey',
        publicKeyJwk: jwk1
      }
    })
    const jwk2 = await MldsaMultikey.toJwk({ keyPair: keyPairImported1 })
    const jwk3 = await MldsaMultikey.toJwk({ keyPair: keyPairImported2 })
    expect(jwk1).toEqual(jwk2)
    expect(jwk1).toEqual(jwk3)
  })
}

export function testJWK({ keyType }: { keyType: MldsaAlgorithm }) {
  it('should round-trip secret JWKs', async () => {
    const keyPair = await MldsaMultikey.generate({
      id: 'urn:uuid:f6164de4-e7e9-4f1e-8ce1-e8023a77f626',
      algorithm: keyType
    })
    const jwk1 = await MldsaMultikey.toJwk({ keyPair, secretKey: true })
    expect(jwk1.priv != null).toBe(true)
    const keyPairImported = await MldsaMultikey.fromJwk({
      jwk: jwk1,
      secretKey: true
    })
    const jwk2 = await MldsaMultikey.toJwk({
      keyPair: keyPairImported,
      secretKey: true
    })
    expect(jwk1).toEqual(jwk2)
  })

  it('should round-trip public JWKs', async () => {
    const keyPair = await MldsaMultikey.generate({
      id: 'urn:uuid:f6164de4-e7e9-4f1e-8ce1-e8023a77f626',
      algorithm: keyType
    })
    const jwk1 = await MldsaMultikey.toJwk({ keyPair })
    expect(jwk1.priv == null).toBe(true)
    const keyPairImported = await MldsaMultikey.fromJwk({ jwk: jwk1 })
    const jwk2 = await MldsaMultikey.toJwk({ keyPair: keyPairImported })
    expect(jwk1).toEqual(jwk2)
  })
}

export function testRaw({ keyType }: { keyType: MldsaAlgorithm }) {
  it('should import raw public key', async () => {
    const keyPair = await MldsaMultikey.generate({ algorithm: keyType })

    // first export
    const expectedPublicKey = base64url
      .decode(keyPair.publicKeyMultibase.slice(1))
      .slice(2)
    const { publicKey } = await keyPair.export({ publicKey: true, raw: true })
    expect(expectedPublicKey).toEqual(publicKey)

    // then import
    const imported = await MldsaMultikey.fromRaw({
      algorithm: keyType,
      publicKey: publicKey as Uint8Array
    })

    // then re-export to confirm
    const { publicKey: publicKey2 } = await imported.export({
      publicKey: true,
      raw: true
    })
    expect(expectedPublicKey).toEqual(publicKey2)
  })

  it('should import raw secret key', async () => {
    const keyPair = await MldsaMultikey.generate({ algorithm: keyType })

    // get the seed from secretSeedMultibase (strip multibase + 2-byte header)
    const seed = base64url
      .decode((keyPair.secretSeedMultibase as string).slice(1))
      .slice(2)
    expect(seed.length).toBe(32)
    const { publicKey } = await keyPair.export({ publicKey: true, raw: true })

    // import using seed + raw public key
    const imported = await MldsaMultikey.fromRaw({
      algorithm: keyType,
      secretKey: seed,
      publicKey: publicKey as Uint8Array
    })

    // confirm the expanded secret key round-trips
    const { secretKey: secretKey1 } = await keyPair.export({
      secretKey: true,
      raw: true
    })
    const { secretKey: secretKey2 } = await imported.export({
      secretKey: true,
      raw: true
    })
    expect(secretKey1).toEqual(secretKey2)
  })
}

function _ensurePublicKeyEncoding({
  keyPair,
  publicKeyMultibase
}: {
  keyPair: MldsaKeyPair
  publicKeyMultibase: string
}) {
  // ML-DSA public keys use base64url multibase (u prefix)
  expect(keyPair.publicKeyMultibase.startsWith('u')).toBe(true)
  expect(publicKeyMultibase.startsWith('u')).toBe(true)
  // decode multibase, strip 2-byte multicodec header to get raw public key
  const multikey = base64url.decode(publicKeyMultibase.slice(1))
  const publicKeyBytes = multikey.subarray(2)
  // independently compute the expected key ID: SHA-256 multihash, base58btc
  const digest = sha256(publicKeyBytes)
  const multihash = new Uint8Array(2 + digest.length)
  multihash[0] = 0x12 // SHA-256 multihash code
  multihash[1] = 0x20 // 32-byte digest length
  multihash.set(digest, 2)
  const expectedKeyId = 'z' + base58.encode(multihash)
  expect(keyPair.id).toBe(`${keyPair.controller}#${expectedKeyId}`)
}
