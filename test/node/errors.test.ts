/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  base58,
  base64,
  base64nopad,
  base64url as base64urlPadded,
  base64urlnopad as base64url,
  hex
} from '@scure/base'
import { createSigner, createVerifier } from '../../src/factory.js'
import {
  getAlgorithmFromPublicMultikey,
  getAlgorithmFromSecretMultikey,
  publicKeyBytesToKeyId,
  publicKeyMultibaseToKeyId,
  setPublicKeyHeader,
  setSecretKeySeedHeader
} from '../../src/helpers.js'
import * as MldsaMultikey from '../../src/index.js'
import {
  exportKeyAsJwk,
  generateKey,
  importKey,
  sign,
  verify
} from '../../src/mldsa.js'
import {
  exportKeyPair,
  importKeyPair,
  publicKeyFromJwk
} from '../../src/serialize.js'
import { stringToUint8Array } from './text-encoder.js'
import { toMultikey } from '../../src/translators.js'
import type { MldsaAlgorithm, MldsaJwk } from '../../src/index.js'

const data = stringToUint8Array('test 1234')

/**
 * Builds a multibase string from a header and a body of the given length.
 *
 * @param options {object}
 * @param options.header {number[]} The two header bytes.
 * @param options.length {number} The body length.
 * @returns {string} The base64url multibase string.
 */
function multibase({
  header,
  length
}: {
  header: number[]
  length: number
}): string {
  const bytes = new Uint8Array(2 + length)
  bytes.set(header)
  return 'u' + base64url.encode(bytes)
}

describe('helpers', () => {
  it('rejects an unknown public multikey header', () => {
    expect(() =>
      getAlgorithmFromPublicMultikey({ publicMultikey: new Uint8Array(4) })
    ).toThrow('Unsupported public multikey header.')
  })

  it('rejects an unknown secret multikey header', () => {
    expect(() =>
      getAlgorithmFromSecretMultikey({ secretMultikey: new Uint8Array(4) })
    ).toThrow('Unsupported secret multikey header.')
  })

  it('rejects an unknown algorithm when setting headers', () => {
    const buffer = new Uint8Array(2)
    const algorithm = 'ML-DSA-1' as MldsaAlgorithm
    expect(() => setSecretKeySeedHeader({ algorithm, buffer })).toThrow(
      'Unsupported algorithm "ML-DSA-1".'
    )
    expect(() => setPublicKeyHeader({ algorithm, buffer })).toThrow(
      'Unsupported algorithm "ML-DSA-1".'
    )
  })

  it('rejects a public key multibase with an unsupported header', () => {
    expect(() =>
      publicKeyMultibaseToKeyId({ publicKeyMultibase: '?123' })
    ).toThrow('"publicKeyMultibase" has unsupported multibase header "?".')
  })

  it('exports isSupportedAlgorithm and the public key headers', async () => {
    expect(MldsaMultikey.isSupportedAlgorithm('ML-DSA-65')).toBe(true)
    expect(MldsaMultikey.isSupportedAlgorithm('ml-dsa-65')).toBe(false)
    expect(MldsaMultikey.isSupportedAlgorithm(undefined)).toBe(false)
    const headers = {
      'ML-DSA-44': MldsaMultikey.MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER,
      'ML-DSA-65': MldsaMultikey.MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER,
      'ML-DSA-87': MldsaMultikey.MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER
    } as const
    for (const [algorithm, header] of Object.entries(headers)) {
      const keyPair = await MldsaMultikey.generate({
        algorithm: algorithm as MldsaMultikey.MldsaAlgorithm
      })
      const bytes = base64url.decode(keyPair.publicKeyMultibase.slice(1))
      expect(bytes.slice(0, 2)).toEqual(header)
    }
  })

  it('derives the same key id from multibase and raw bytes', async () => {
    const keyPair = await MldsaMultikey.generate()
    const { publicKey } = await keyPair.export({ publicKey: true, raw: true })
    const fromBytes = publicKeyBytesToKeyId({
      publicKeyBytes: publicKey as Uint8Array
    })
    const fromMultibase = publicKeyMultibaseToKeyId({
      publicKeyMultibase: keyPair.publicKeyMultibase as string
    })
    expect(fromBytes).toMatch(/^z[1-9A-HJ-NP-Za-km-z]+$/)
    expect(fromMultibase).toBe(fromBytes)
  })

  it('builds the key id from the controller when generating', async () => {
    const controller = 'did:example:123'
    const generated = await MldsaMultikey.generate({ controller })
    const keyId = publicKeyMultibaseToKeyId({
      publicKeyMultibase: generated.publicKeyMultibase as string
    })
    expect(generated.id).toBe(`${controller}#${keyId}`)

    const imported = await MldsaMultikey.from({
      key: {
        controller,
        type: 'Multikey',
        publicKeyMultibase: generated.publicKeyMultibase
      }
    })
    expect(imported.id).toBe(generated.id)
  })
})

describe('serialize', () => {
  it('requires publicKey or secretKey when exporting', async () => {
    const keyPair = await MldsaMultikey.generate()
    await expect(exportKeyPair({ keyPair })).rejects.toThrow(
      'Export requires specifying either "publicKey" or "secretKey".'
    )
  })

  it('requires publicKeyMultibase when importing', async () => {
    await expect(importKeyPair({})).rejects.toThrow(
      'The "publicKeyMultibase" property is required.'
    )
  })

  it('rejects a publicKeyMultibase with an unsupported header', async () => {
    await expect(importKeyPair({ publicKeyMultibase: '?123' })).rejects.toThrow(
      '"publicKeyMultibase" has unsupported multibase header "?".'
    )
  })

  it('rejects a publicKeyMultibase that does not decode', async () => {
    await expect(
      importKeyPair({ publicKeyMultibase: 'z0OIl' })
    ).rejects.toThrow('"publicKeyMultibase" is not a valid multibase string.')
  })

  it('imports keys in other multibase encodings', async () => {
    const keyPair = await MldsaMultikey.generate()
    const publicBytes = base64url.decode(keyPair.publicKeyMultibase.slice(1))
    const seedBytes = base64url.decode(
      (keyPair.secretSeedMultibase as string).slice(1)
    )
    const encodings = [
      { header: 'z', coder: base58 },
      { header: 'f', coder: hex },
      { header: 'm', coder: base64nopad },
      { header: 'M', coder: base64 },
      { header: 'U', coder: base64urlPadded }
    ]
    for (const { header, coder } of encodings) {
      const imported = await MldsaMultikey.from({
        key: {
          type: 'Multikey',
          publicKeyMultibase: header + coder.encode(publicBytes),
          secretSeedMultibase: header + coder.encode(seedBytes)
        }
      })
      // exports always use base64url
      expect(imported.publicKeyMultibase).toBe(keyPair.publicKeyMultibase)
      expect(imported.secretSeedMultibase).toBe(keyPair.secretSeedMultibase)
    }
  })

  it('rejects a publicKeyMultibase with an unknown header', async () => {
    const publicKeyMultibase = multibase({ header: [0, 0], length: 32 })
    await expect(importKeyPair({ publicKeyMultibase })).rejects.toThrow(
      'Unsupported public key multikey header.'
    )
  })

  it('rejects a secretSeedMultibase with an unsupported header', async () => {
    const keyPair = await MldsaMultikey.generate()
    await expect(
      importKeyPair({
        publicKeyMultibase: keyPair.publicKeyMultibase,
        secretSeedMultibase: '?123'
      })
    ).rejects.toThrow(
      '"secretSeedMultibase" has unsupported multibase header "?".'
    )
  })

  it('rejects a secret key from a different algorithm', async () => {
    const keyPair44 = await MldsaMultikey.generate({ algorithm: 'ML-DSA-44' })
    const keyPair65 = await MldsaMultikey.generate({ algorithm: 'ML-DSA-65' })
    await expect(
      importKeyPair({
        publicKeyMultibase: keyPair44.publicKeyMultibase,
        secretSeedMultibase: keyPair65.secretSeedMultibase
      })
    ).rejects.toThrow(
      "Public key algorithm ('ML-DSA-44') does not match " +
        "secret key algorithm ('ML-DSA-65')."
    )
  })

  it('rejects a secret key with an unknown header', async () => {
    const keyPair = await MldsaMultikey.generate()
    await expect(
      importKeyPair({
        publicKeyMultibase: keyPair.publicKeyMultibase,
        secretSeedMultibase: multibase({ header: [0, 0], length: 32 })
      })
    ).rejects.toThrow('Unsupported secret multikey header.')
  })

  it('rejects a JWK that is not of type AKP', async () => {
    const jwk = { kty: 'OKP' } as unknown as MldsaJwk
    await expect(publicKeyFromJwk({ jwk })).rejects.toThrow(
      '"jwk.kty" must be "AKP".'
    )
  })

  it('rejects a JWK with an unsupported alg', async () => {
    const jwk = {
      kty: 'AKP',
      alg: 'ML-DSA-1',
      pub: 'AAAA'
    } as unknown as MldsaJwk
    await expect(publicKeyFromJwk({ jwk })).rejects.toThrow(
      'Unsupported JWK alg "ML-DSA-1".'
    )
  })
})

describe('mldsa', () => {
  it('rejects an unsupported algorithm when generating', async () => {
    await expect(
      generateKey({ algorithm: 'ML-DSA-1' as MldsaAlgorithm })
    ).rejects.toThrow('Unsupported algorithm "ML-DSA-1".')
  })

  it('rejects sign() with non-Uint8Array data', async () => {
    const { secretKey } = await generateKey({ algorithm: 'ML-DSA-44' })
    await expect(
      sign({ secretKey, data: 'text' as unknown as Uint8Array })
    ).rejects.toThrow('"data" must be a Uint8Array.')
  })

  it('rejects sign() with a missing or wrong key', async () => {
    const { publicKey } = await generateKey({ algorithm: 'ML-DSA-44' })
    await expect(sign({ secretKey: undefined as never, data })).rejects.toThrow(
      'Invalid key.'
    )
    await expect(sign({ secretKey: publicKey as never, data })).rejects.toThrow(
      'Expected a private key.'
    )
  })

  it('rejects sign() with an unsupported key algorithm', async () => {
    const { secretKey } = await generateKey({ algorithm: 'ML-DSA-44' })
    const badKey = { ...secretKey, algorithm: 'ML-DSA-1' as MldsaAlgorithm }
    await expect(sign({ secretKey: badKey, data })).rejects.toThrow(
      'Unsupported algorithm "ML-DSA-1".'
    )
  })

  it('rejects verify() with invalid arguments', async () => {
    const { publicKey, secretKey } = await generateKey({
      algorithm: 'ML-DSA-44'
    })
    const signature = await sign({ secretKey, data })
    await expect(
      verify({ publicKey, signature, data: 'text' as unknown as Uint8Array })
    ).rejects.toThrow('"data" must be a Uint8Array.')
    await expect(
      verify({ publicKey, signature: 'sig' as unknown as Uint8Array, data })
    ).rejects.toThrow('"signature" must be a Uint8Array.')
    await expect(
      verify({ publicKey: undefined as never, signature, data })
    ).rejects.toThrow('Invalid key.')
    await expect(
      verify({ publicKey: secretKey as never, signature, data })
    ).rejects.toThrow('Expected a public key.')
    const badKey = { ...publicKey, algorithm: 'ML-DSA-1' as MldsaAlgorithm }
    await expect(
      verify({ publicKey: badKey, signature, data })
    ).rejects.toThrow('Unsupported algorithm "ML-DSA-1".')
  })

  describe('importKey', () => {
    const algorithm: MldsaAlgorithm = 'ML-DSA-44'

    it('rejects an unsupported algorithm', async () => {
      await expect(
        importKey({
          format: 'raw-public',
          keyData: new Uint8Array(10),
          algorithm: 'ML-DSA-1' as MldsaAlgorithm
        })
      ).rejects.toThrow('Unsupported algorithm "ML-DSA-1".')
    })

    it('rejects non-Uint8Array raw keyData', async () => {
      await expect(
        importKey({ format: 'raw-public', keyData: 'abc' as never, algorithm })
      ).rejects.toThrow('"keyData" must be a Uint8Array.')
      await expect(
        importKey({ format: 'raw-seed', keyData: 'abc' as never, algorithm })
      ).rejects.toThrow('"keyData" must be a Uint8Array.')
    })

    it('rejects a seed of the wrong length', async () => {
      await expect(
        importKey({
          format: 'raw-seed',
          keyData: new Uint8Array(31),
          algorithm
        })
      ).rejects.toThrow('Secret key seed must be 32 bytes.')
    })

    it('rejects an unsupported format', async () => {
      await expect(
        importKey({
          format: 'pkcs8' as never,
          keyData: new Uint8Array(32),
          algorithm
        })
      ).rejects.toThrow('Unsupported key format "pkcs8".')
    })

    it('rejects JWKs with a bad kty, alg, or no key material', async () => {
      await expect(
        importKey({
          format: 'jwk',
          keyData: { kty: 'OKP' } as unknown as MldsaJwk,
          algorithm
        })
      ).rejects.toThrow('JWK "kty" must be "AKP", got "OKP".')
      await expect(
        importKey({
          format: 'jwk',
          keyData: { kty: 'AKP', alg: 'ML-DSA-65' } as MldsaJwk,
          algorithm
        })
      ).rejects.toThrow('JWK "alg" must be "ML-DSA-44", got "ML-DSA-65".')
      await expect(
        importKey({
          format: 'jwk',
          keyData: { kty: 'AKP', alg: algorithm } as MldsaJwk,
          algorithm
        })
      ).rejects.toThrow('JWK missing "pub" field.')
    })

    it('rejects a JWK with a short priv seed', async () => {
      const priv = base64url.encode(new Uint8Array(16))
      await expect(
        importKey({
          format: 'jwk',
          keyData: { kty: 'AKP', alg: algorithm, priv } as MldsaJwk,
          algorithm
        })
      ).rejects.toThrow('Secret key seed must be 32 bytes.')
    })

    it('rejects a JWK whose pub does not match priv', async () => {
      const first = await generateKey({ algorithm })
      const second = await generateKey({ algorithm })
      const jwk = exportKeyAsJwk({ key: first.secretKey })
      jwk.pub = exportKeyAsJwk({ key: second.publicKey }).pub
      await expect(
        importKey({ format: 'jwk', keyData: jwk, algorithm })
      ).rejects.toThrow(
        'JWK "pub" does not match public key derived from "priv".'
      )
    })

    it('imports a JWK with only pub as a public key', async () => {
      const { publicKey } = await generateKey({ algorithm })
      const jwk = exportKeyAsJwk({ key: publicKey })
      const key = await importKey({ format: 'jwk', keyData: jwk, algorithm })
      expect(key).toEqual(publicKey)
    })

    it('accepts a JWK whose pub matches priv', async () => {
      const { publicKey, secretKey } = await generateKey({ algorithm })
      const jwk = exportKeyAsJwk({ key: secretKey })
      jwk.pub = exportKeyAsJwk({ key: publicKey }).pub
      const key = await importKey({ format: 'jwk', keyData: jwk, algorithm })
      expect(key.type).toBe('private')
    })
  })
})

describe('factory', () => {
  it('createSigner() requires a secret key', () => {
    expect(() => createSigner({ id: 'did:example:1#key' })).toThrow(
      '"secretKey" is required for signing.'
    )
  })

  it('createVerifier() requires a public key', () => {
    expect(() => createVerifier({ id: 'did:example:1#key' })).toThrow(
      '"publicKey" is required for verifying.'
    )
  })

  it('signer() throws for a public-only key pair', async () => {
    const keyPair = await MldsaMultikey.from({
      key: {
        id: 'did:example:1#key',
        type: 'Multikey',
        publicKeyMultibase: (await MldsaMultikey.generate()).publicKeyMultibase
      }
    })
    expect(() => keyPair.signer()).toThrow(
      '"secretKey" is required for signing.'
    )
  })

  it('signer() throws for a key pair without an id', async () => {
    const keyPair = await MldsaMultikey.generate()
    expect(() => keyPair.signer()).toThrow(
      'A signer() requires a key id to be set.'
    )
  })

  it('didKeySigner() signs as the did:key of the key pair', async () => {
    const keyPair = await MldsaMultikey.generate()
    const signer = keyPair.didKeySigner()
    expect(signer.id).toBe(`did:key:${keyPair.publicKeyMultibase}#vm`)
    expect(keyPair.id).toBeUndefined()

    const data = new TextEncoder().encode('test data goes here')
    const signature = await signer.sign({ data })
    expect(await keyPair.verifier().verify({ data, signature })).toBe(true)
  })

  it('derives a #vm key id when the controller is the did:key of the key', async () => {
    const { publicKeyMultibase, secretSeedMultibase } =
      await MldsaMultikey.generate()
    const controller = `did:key:${publicKeyMultibase}`

    const fromMultikey = await MldsaMultikey.from({
      key: { type: 'Multikey', controller, publicKeyMultibase }
    })
    expect(fromMultikey.id).toBe(`${controller}#vm`)

    const jwk = await MldsaMultikey.toJwk({ keyPair: fromMultikey })
    const fromJwk = await MldsaMultikey.fromJwk({ jwk, controller })
    expect(fromJwk.id).toBe(`${controller}#vm`)

    const signingKeyPair = await MldsaMultikey.from({
      key: {
        type: 'Multikey',
        controller,
        publicKeyMultibase,
        secretSeedMultibase
      }
    })
    expect(signingKeyPair.signer().id).toBe(signingKeyPair.didKeySigner().id)
  })

  it('derives a #vm key id whatever encoding the did:key and key use', async () => {
    const { publicKeyMultibase } = await MldsaMultikey.generate()
    const base58Multibase =
      'z' + base58.encode(base64url.decode(publicKeyMultibase.slice(1)))
    const encodings = [publicKeyMultibase, base58Multibase]
    for (const controllerKey of encodings) {
      const controller = `did:key:${controllerKey}`
      for (const keyMultibase of encodings) {
        const keyPair = await MldsaMultikey.from({
          key: {
            type: 'Multikey',
            controller,
            publicKeyMultibase: keyMultibase
          }
        })
        expect(keyPair.id).toBe(`${controller}#vm`)
      }
    }
  })

  it('derives a hashed key id for the did:key of another key', async () => {
    const { publicKeyMultibase } = await MldsaMultikey.generate()
    const other = await MldsaMultikey.generate()
    for (const controller of [
      `did:key:${other.publicKeyMultibase}`,
      'did:key:?notmultibase'
    ]) {
      const keyPair = await MldsaMultikey.from({
        key: { type: 'Multikey', controller, publicKeyMultibase }
      })
      const keyId = publicKeyMultibaseToKeyId({ publicKeyMultibase })
      expect(keyPair.id).toBe(`${controller}#${keyId}`)
    }
  })

  it('keeps the key id of an imported key document', async () => {
    const { publicKeyMultibase, secretSeedMultibase } =
      await MldsaMultikey.generate()
    const id =
      'did:example:1234#zQmaLUyGDDX2i8mW4gn76k5xn5dhumXpDM6tjdjV4pRinU6'
    const keyPair = await MldsaMultikey.from({
      key: {
        id,
        type: 'Multikey',
        controller: 'did:example:1234',
        publicKeyMultibase,
        secretSeedMultibase
      }
    })
    expect(keyPair.id).toBe(id)
    expect(keyPair.signer().id).toBe(id)
    expect((await keyPair.export({ publicKey: true })).id).toBe(id)
  })

  it('derives a multihash key id for the did:key of another key', async () => {
    const other = await MldsaMultikey.generate()
    const controller = `did:key:${other.publicKeyMultibase}`
    const keyPair = await MldsaMultikey.generate({ controller })
    expect(keyPair.id?.startsWith(`${controller}#zQm`)).toBe(true)
  })

  // the did:key prefix of each parameter set, per the did:key specification
  it.each([
    ['ML-DSA-44', 'did:key:ukC'],
    ['ML-DSA-65', 'did:key:ukS'],
    ['ML-DSA-87', 'did:key:uki']
  ] as const)(
    'didKeySigner() id for %s starts with %s and ends with #vm',
    async (algorithm, prefix) => {
      const keyPair = await MldsaMultikey.generate({ algorithm })
      const { id } = keyPair.didKeySigner()
      expect(id.startsWith(prefix)).toBe(true)
      expect(id.endsWith('#vm')).toBe(true)
    }
  )
})

describe('translators', () => {
  it('rejects an unsupported key type', async () => {
    await expect(
      toMultikey({ keyPair: { type: 'Ed25519VerificationKey2020' } })
    ).rejects.toThrow('Unsupported key type "Ed25519VerificationKey2020".')
  })

  it('converts a Multikey-typed key pair', async () => {
    const result = await toMultikey({
      keyPair: {
        id: 'did:example:1#key',
        controller: 'did:example:1',
        type: 'Multikey',
        publicKeyMultibase: 'uabc'
      }
    })
    expect(result).toEqual({
      '@context': 'https://w3id.org/security/multikey/v1',
      id: 'did:example:1#key',
      type: 'Multikey',
      controller: 'did:example:1',
      publicKeyMultibase: 'uabc',
      secretSeedMultibase: undefined
    })
  })
})

describe('index', () => {
  it('from() rejects an unsupported key type without a JWK', async () => {
    await expect(
      MldsaMultikey.from({
        key: { type: 'Ed25519VerificationKey2020' } as never
      })
    ).rejects.toThrow('Unsupported key type "Ed25519VerificationKey2020".')
  })

  it('from() rejects a non-object key', async () => {
    await expect(
      MldsaMultikey.from({ key: 'string' as never })
    ).rejects.toThrow()
  })

  it('from() rejects a Multikey with the wrong context', async () => {
    const keyPair = await MldsaMultikey.generate()
    await expect(
      MldsaMultikey.from({
        key: {
          '@context': 'https://example.com/other/v1',
          type: 'Multikey',
          publicKeyMultibase: keyPair.publicKeyMultibase
        }
      })
    ).rejects.toThrow(
      '"key" must be a Multikey with context ' +
        '"https://w3id.org/security/multikey/v1".'
    )
  })

  it('from() accepts a context array that includes the Multikey URL', async () => {
    const keyPair = await MldsaMultikey.generate()
    const imported = await MldsaMultikey.from({
      key: {
        '@context': [
          'https://example.com/x',
          'https://w3id.org/security/multikey/v1'
        ],
        type: 'Multikey',
        publicKeyMultibase: keyPair.publicKeyMultibase
      }
    })
    expect(imported.publicKeyMultibase).toBe(keyPair.publicKeyMultibase)
  })

  it('from() imports a JsonWebKey with a publicKeyJwk', async () => {
    const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-65' })
    const publicKeyJwk = await MldsaMultikey.toJwk({ keyPair })
    const imported = await MldsaMultikey.from({
      key: {
        id: 'did:example:1#key',
        controller: 'did:example:1',
        type: 'JsonWebKey',
        publicKeyJwk
      }
    })
    expect(imported.id).toBe('did:example:1#key')
    expect(imported.controller).toBe('did:example:1')
    expect(imported.publicKeyMultibase).toBe(keyPair.publicKeyMultibase)
  })

  it('fromJwk() imports the secret key only when asked', async () => {
    const keyPair = await MldsaMultikey.generate()
    const jwk = await MldsaMultikey.toJwk({ keyPair, secretKey: true })
    expect(jwk.priv).toBeDefined()
    expect(jwk.pub).toBeDefined()
    const withSecret = await MldsaMultikey.fromJwk({ jwk, secretKey: true })
    expect(withSecret.secretSeedMultibase).toBe(keyPair.secretSeedMultibase)
    const withoutSecret = await MldsaMultikey.fromJwk({ jwk })
    expect(withoutSecret.secretSeedMultibase).toBeUndefined()
  })

  it('toJwk() accepts a serialized Multikey', async () => {
    const keyPair = await MldsaMultikey.generate()
    const serialized = await keyPair.export({ publicKey: true })
    const jwk = await MldsaMultikey.toJwk({ keyPair: serialized })
    expect(jwk).toEqual(await MldsaMultikey.toJwk({ keyPair }))
  })

  it('toJwk() omits priv when the key pair has no secret key', async () => {
    const keyPair = await MldsaMultikey.generate()
    const publicOnly = await MldsaMultikey.from({
      key: {
        type: 'Multikey',
        publicKeyMultibase: keyPair.publicKeyMultibase
      }
    })
    const jwk = await MldsaMultikey.toJwk({
      keyPair: publicOnly,
      secretKey: true
    })
    expect(jwk.priv).toBeUndefined()
    expect(jwk.pub).toBeDefined()
  })

  it('fromJwk() derives the public key of a JWK with only priv', async () => {
    const keyPair = await MldsaMultikey.generate()
    const { priv } = await MldsaMultikey.toJwk({ keyPair, secretKey: true })
    const jwk = { kty: 'AKP', alg: 'ML-DSA-44', priv } as MldsaJwk
    const imported = await MldsaMultikey.fromJwk({ jwk, secretKey: true })
    expect(imported.publicKeyMultibase).toBe(keyPair.publicKeyMultibase)
    expect(imported.secretSeedMultibase).toBe(keyPair.secretSeedMultibase)
  })

  it('fromJwk() rejects a JWK with no key material', async () => {
    const jwk = { kty: 'AKP', alg: 'ML-DSA-44' } as MldsaJwk
    await expect(MldsaMultikey.fromJwk({ jwk })).rejects.toThrow(
      'JWK missing "pub" field.'
    )
  })

  it('from() rejects a secret key of another key pair', async () => {
    const keyPair = await MldsaMultikey.generate()
    const other = await MldsaMultikey.generate()
    const exported = await keyPair.export({ publicKey: true })
    await expect(
      MldsaMultikey.from({
        key: { ...exported, secretSeedMultibase: other.secretSeedMultibase }
      })
    ).rejects.toThrow(
      'Public key does not match the public key derived from the secret key.'
    )
  })

  it('carries revoked through import and export', async () => {
    const keyPair = await MldsaMultikey.generate({
      controller: 'did:example:1'
    })
    const revoked = '2020-01-01T00:00:00Z'
    const exported = await keyPair.export({ publicKey: true })
    const imported = await MldsaMultikey.from({
      key: { ...exported, revoked }
    })
    expect(imported.revoked).toBe(revoked)
    expect((await imported.export({ publicKey: true })).revoked).toBe(revoked)
    expect('revoked' in exported).toBe(false)

    const fromJsonWebKey = await MldsaMultikey.from({
      key: {
        id: keyPair.id,
        type: 'JsonWebKey',
        controller: keyPair.controller,
        revoked,
        publicKeyJwk: await MldsaMultikey.toJwk({ keyPair })
      }
    })
    expect(fromJsonWebKey.revoked).toBe(revoked)
  })

  describe('fromRaw', () => {
    it('rejects a secret key of another key pair', async () => {
      const keyPair = await MldsaMultikey.generate()
      const other = await MldsaMultikey.generate()
      const { publicKey } = await keyPair.export({ publicKey: true, raw: true })
      const { secretKey } = await other.export({ secretKey: true, raw: true })
      await expect(
        MldsaMultikey.fromRaw({
          publicKey: publicKey as Uint8Array,
          secretKey: secretKey as Uint8Array
        })
      ).rejects.toThrow(
        'Public key does not match the public key derived from the secret key.'
      )
    })

    it('rejects a non-Uint8Array secretKey', async () => {
      const keyPair = await MldsaMultikey.generate()
      const { publicKey } = await keyPair.export({
        publicKey: true,
        raw: true
      })
      await expect(
        MldsaMultikey.fromRaw({
          publicKey: publicKey as Uint8Array,
          secretKey: 'abc' as never
        })
      ).rejects.toThrow('"secretKey" must be a Uint8Array.')
    })

    it('rejects a non-Uint8Array publicKey', async () => {
      await expect(
        MldsaMultikey.fromRaw({ publicKey: 'abc' as never })
      ).rejects.toThrow('"publicKey" must be a Uint8Array.')
    })

    it('round-trips raw public and secret key bytes', async () => {
      const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-87' })
      const raw = await keyPair.export({
        publicKey: true,
        secretKey: true,
        raw: true
      })
      const imported = await MldsaMultikey.fromRaw({
        algorithm: 'ML-DSA-87',
        publicKey: raw.publicKey as Uint8Array,
        secretKey: raw.secretKey as Uint8Array
      })
      expect(imported.publicKeyMultibase).toBe(keyPair.publicKeyMultibase)
      expect(imported.secretSeedMultibase).toBe(keyPair.secretSeedMultibase)
    })
  })
})

describe('crypto-reactnative', () => {
  it('derives, signs and verifies', async () => {
    const reactNative = await import('../../src/crypto-reactnative.js')
    const algorithm: MldsaAlgorithm = 'ML-DSA-44'
    const seed = new Uint8Array(32).fill(3)
    const secretKey = {
      type: 'private' as const,
      algorithm,
      _seedBytes: seed
    }
    const publicKey = {
      type: 'public' as const,
      algorithm,
      _keyBytes: await reactNative.derivePublicKey({ secretKey })
    }
    const signature = await reactNative.sign({ secretKey, data })
    expect(await reactNative.verify({ publicKey, signature, data })).toBe(true)
    expect(
      await reactNative.verify({
        publicKey,
        signature,
        data: stringToUint8Array('other')
      })
    ).toBe(false)
  })
})

describe('crypto-reactnative environment check', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.resetModules()
  })

  it('throws without crypto.getRandomValues', async () => {
    vi.stubGlobal('crypto', undefined)
    vi.resetModules()
    await expect(import('../../src/crypto-reactnative.js')).rejects.toThrow(
      'Environment does not provide "crypto.getRandomValues".'
    )
  })
})

describe('crypto-browser JavaScript fallback', () => {
  const algorithm: MldsaAlgorithm = 'ML-DSA-44'
  const seed = new Uint8Array(32).fill(5)

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.resetModules()
  })

  /**
   * Imports a fresh crypto-browser module with the given WebCrypto stub.
   *
   * @param subtle {object | undefined} The stub for `crypto.subtle`.
   * @returns {Promise<typeof import('../../src/crypto-browser.js')>} The module.
   */
  async function loadWith(subtle: object | undefined) {
    vi.stubGlobal('crypto', {
      subtle,
      getRandomValues: globalThis.crypto.getRandomValues.bind(globalThis.crypto)
    })
    vi.resetModules()
    return import('../../src/crypto-browser.js')
  }

  it('reports no native support without crypto.subtle', async () => {
    const browser = await loadWith(undefined)
    expect(await browser.isNativeSupported({ algorithm })).toBe(false)
  })

  it('reports no native support if the round trip throws', async () => {
    const browser = await loadWith({
      getPublicKey: async () => {
        throw new Error('not implemented')
      },
      importKey: async () => {
        throw new Error('not implemented')
      }
    })
    expect(await browser.isNativeSupported({ algorithm })).toBe(false)
  })

  it('caches the support check per algorithm', async () => {
    const browser = await loadWith(undefined)
    const first = browser.isNativeSupported({ algorithm })
    expect(browser.isNativeSupported({ algorithm })).toBe(first)
  })

  it('derives, signs and verifies with the JavaScript backend', async () => {
    const browser = await loadWith(undefined)
    const noble = await import('../../src/crypto-noble.js')
    const secretKey = {
      type: 'private' as const,
      algorithm,
      _seedBytes: seed
    }
    const publicBytes = await browser.derivePublicKey({ secretKey })
    expect(publicBytes).toEqual(await noble.derivePublicKey({ secretKey }))

    const publicKey = {
      type: 'public' as const,
      algorithm,
      _keyBytes: publicBytes
    }
    const signature = await browser.sign({ secretKey, data })
    expect(await browser.verify({ publicKey, signature, data })).toBe(true)
    expect(
      await browser.verify({
        publicKey,
        signature,
        data: stringToUint8Array('other')
      })
    ).toBe(false)
  })
})

describe('crypto-noble', () => {
  it('rejects an unsupported algorithm', async () => {
    const noble = await import('../../src/crypto-noble.js')
    await expect(
      noble.derivePublicKey({
        secretKey: {
          type: 'private',
          algorithm: 'ML-DSA-1' as MldsaAlgorithm,
          _seedBytes: new Uint8Array(32)
        }
      })
    ).rejects.toThrow('Unsupported algorithm "ML-DSA-1".')
  })
})
