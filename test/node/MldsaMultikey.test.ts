/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import { base64urlnopad as base64url } from '@scure/base'
import { describe, expect, it } from 'vitest'
import * as MldsaMultikey from '../../src/index.js'

describe('MldsaMultikey', () => {
  describe('module', () => {
    it('should have proper exports', async () => {
      expect(MldsaMultikey).toHaveProperty('generate')
      expect(MldsaMultikey).toHaveProperty('from')
      expect(MldsaMultikey).toHaveProperty('fromJwk')
      expect(MldsaMultikey).toHaveProperty('toJwk')
    })

    it('should export the algorithm names', async () => {
      expect(Object.values(MldsaMultikey.ALGORITHM)).toEqual([
        'ML-DSA-44',
        'ML-DSA-65',
        'ML-DSA-87'
      ])
    })
  })

  describe('MldsaKeyPairClass', () => {
    const { MldsaKeyPairClass } = MldsaMultikey

    it('should list the multibase header of each parameter set', async () => {
      const algorithms = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const
      for (const [index, algorithm] of algorithms.entries()) {
        const keyPair = await MldsaKeyPairClass.generate({ algorithm })
        const header = MldsaKeyPairClass.multibaseHeaders[index] as string
        expect(keyPair.publicKeyMultibase.startsWith(header)).toBe(true)
      }
    })

    it('should import a public key from a publicKeyMultibase', async () => {
      const { publicKeyMultibase } = await MldsaMultikey.generate()
      const keyPair = await MldsaKeyPairClass.from({ publicKeyMultibase })
      expect(keyPair.publicKeyMultibase).toBe(publicKeyMultibase)
      expect(keyPair.secretKey).toBeUndefined()
    })

    it('should declare the did:key fragment on a key pair', async () => {
      const keyPair = await MldsaKeyPairClass.generate()
      expect(keyPair.didKeyFragment).toBe('vm')
      expect(keyPair.didKeySigner().id).toBe(
        `did:key:${keyPair.publicKeyMultibase}#vm`
      )
    })
  })

  describe('generate() from a seed', () => {
    const algorithms = Object.values(MldsaMultikey.ALGORITHM)

    it.each(algorithms)(
      'gives the same %s key pair for the same seed',
      async algorithm => {
        const seed = new Uint8Array(32).fill(7)
        const first = await MldsaMultikey.generate({ algorithm, seed })
        const second = await MldsaMultikey.generate({ algorithm, seed })
        expect(first.publicKeyMultibase).toBe(second.publicKeyMultibase)
        const { secretKey } = await first.export({
          secretKey: true,
          raw: true
        })
        expect(secretKey).toEqual(seed)
        // the key pair holds a copy of the seed
        seed.fill(0)
        const exported = await first.export({ secretKey: true, raw: true })
        expect(exported.secretKey).toEqual(new Uint8Array(32).fill(7))
      }
    )

    it('gives another key pair for another seed', async () => {
      const first = await MldsaMultikey.generate({
        seed: new Uint8Array(32).fill(1)
      })
      const second = await MldsaMultikey.generate({
        seed: new Uint8Array(32).fill(2)
      })
      expect(first.publicKeyMultibase).not.toBe(second.publicKeyMultibase)
    })

    it('rejects a seed of the wrong length', async () => {
      await expect(
        MldsaMultikey.generate({ seed: new Uint8Array(31) })
      ).rejects.toThrow('Secret key seed must be 32 bytes.')
    })

    it('rejects a seed that is not a Uint8Array', async () => {
      await expect(
        MldsaMultikey.generate({ seed: 'seed' as unknown as Uint8Array })
      ).rejects.toThrow('"seed" must be a Uint8Array.')
    })
  })

  describe('public key length', () => {
    const algorithms = Object.values(MldsaMultikey.ALGORITHM)

    it.each(algorithms)('fromRaw() rejects a short %s key', async algorithm => {
      const keyPair = await MldsaMultikey.generate({ algorithm })
      const { publicKey } = await keyPair.export({ publicKey: true, raw: true })
      await expect(
        MldsaMultikey.fromRaw({
          algorithm,
          publicKey: (publicKey as Uint8Array).slice(1)
        })
      ).rejects.toThrow(`${algorithm} public key must be`)
    })

    it.each(algorithms)('fromJwk() rejects a long %s key', async algorithm => {
      const keyPair = await MldsaMultikey.generate({ algorithm })
      const jwk = await MldsaMultikey.toJwk({ keyPair })
      const longKey = new Uint8Array([
        ...base64url.decode(jwk.pub as string),
        0
      ])
      await expect(
        MldsaMultikey.fromJwk({
          jwk: { ...jwk, pub: base64url.encode(longKey) }
        })
      ).rejects.toThrow(`${algorithm} public key must be`)
    })

    it('fromRaw() rejects a key from another parameter set', async () => {
      const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-44' })
      const { publicKey } = await keyPair.export({ publicKey: true, raw: true })
      // an ML-DSA-44 key imported as ML-DSA-65 has the wrong length
      await expect(
        MldsaMultikey.fromRaw({
          algorithm: 'ML-DSA-65',
          publicKey: publicKey as Uint8Array
        })
      ).rejects.toThrow('ML-DSA-65 public key must be 1952 bytes.')
    })
  })

  describe('export', () => {
    it('raw export leaves out a missing secret key', async () => {
      const generated = await MldsaMultikey.generate({ algorithm: 'ML-DSA-44' })
      const publicOnly = await MldsaMultikey.from({
        key: await generated.export({ publicKey: true })
      })
      const exported = await publicOnly.export({
        publicKey: true,
        secretKey: true,
        raw: true
      })
      expect(exported.publicKey).toBeInstanceOf(Uint8Array)
      expect(exported).not.toHaveProperty('secretKey')
    })
  })

  describe('algorithm', () => {
    it('deriveSecret() should not be supported', async () => {
      const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-44' })

      let err: any
      try {
        await keyPair.deriveSecret({ publicKey: keyPair })
      } catch (e) {
        err = e
      }
      expect(err).toBeDefined()
      expect(err).not.toBeNull()
      expect(err.name).toBe('NotSupportedError')
    })
  })

  describe('from', () => {
    it('should error if publicKeyMultibase property is missing', async () => {
      let error: any
      try {
        await MldsaMultikey.from({ key: {} })
      } catch (e) {
        error = e
      }
      expect(error).toBeInstanceOf(TypeError)
      expect(error.message).toBe(
        'The "publicKeyMultibase" property is required.'
      )
    })
  })
})
