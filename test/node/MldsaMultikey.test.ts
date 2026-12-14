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
