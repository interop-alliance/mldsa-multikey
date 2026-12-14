/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import { describe, expect, it } from 'vitest'
import * as native from '../../src/crypto-browser.js'
import * as noble from '../../src/crypto-noble.js'
import type {
  MldsaAlgorithm,
  MldsaPublicKey,
  MldsaSecretKey
} from '../../src/types.js'
import { stringToUint8Array } from './text-encoder.js'

const ALGORITHMS: MldsaAlgorithm[] = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']

// The browser backend also runs in Node.js releases that implement ML-DSA in
// WebCrypto, which lets these tests compare it with the JavaScript backend.
describe.each(ALGORITHMS)('crypto-browser %s', async algorithm => {
  const supported = await native.isNativeSupported({ algorithm })
  const seed = new Uint8Array(32).fill(7)
  const data = stringToUint8Array('test 1234')

  async function createKeys(): Promise<{
    publicKey: MldsaPublicKey
    secretKey: MldsaSecretKey
  }> {
    const secretKey: MldsaSecretKey = {
      type: 'private',
      algorithm,
      _seedBytes: seed
    }
    return {
      publicKey: {
        type: 'public',
        algorithm,
        _keyBytes: await noble.derivePublicKey({ secretKey })
      },
      secretKey
    }
  }

  describe.skipIf(!supported)('native WebCrypto', () => {
    it('derives the same public key as the JavaScript backend', async () => {
      const { publicKey, secretKey } = await createKeys()
      const derived = await native.derivePublicKey({ secretKey })
      expect(derived).toEqual(publicKey._keyBytes)
    })

    it('produces signatures the JavaScript backend verifies', async () => {
      const { publicKey, secretKey } = await createKeys()
      const signature = await native.sign({ secretKey, data })
      expect(await noble.verify({ publicKey, signature, data })).toBe(true)
    })

    it('verifies signatures from the JavaScript backend', async () => {
      const { publicKey, secretKey } = await createKeys()
      const signature = await noble.sign({ secretKey, data })
      expect(await native.verify({ publicKey, signature, data })).toBe(true)
    })

    it('fails if signing data is changed', async () => {
      const { publicKey, secretKey } = await createKeys()
      const signature = await native.sign({ secretKey, data })
      const changedData = stringToUint8Array('test 4321')
      expect(
        await native.verify({ publicKey, signature, data: changedData })
      ).toBe(false)
    })

    it('fails if signature has the wrong length', async () => {
      const { publicKey, secretKey } = await createKeys()
      const signature = await native.sign({ secretKey, data })
      expect(
        await native.verify({
          publicKey,
          signature: signature.slice(1),
          data
        })
      ).toBe(false)
    })

    it('fails if public key has the wrong length', async () => {
      const { publicKey, secretKey } = await createKeys()
      const signature = await native.sign({ secretKey, data })
      publicKey._keyBytes = publicKey._keyBytes.slice(1)
      expect(await native.verify({ publicKey, signature, data })).toBe(false)
    })
  })
})
