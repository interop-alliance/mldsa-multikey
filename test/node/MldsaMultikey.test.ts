/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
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
