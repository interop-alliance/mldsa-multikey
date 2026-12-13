/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */

import { describe } from 'vitest'
import {
  testAlgorithm,
  testExport,
  testFrom,
  testGenerate,
  testJWK,
  testRaw,
  testSignVerify
} from './assertions.js'
import { multikeys } from './mock-data.js'

describe('mldsa-multikey', function () {
  for (const [keyType, options] of multikeys) {
    const { id, serializedKeyPair } = options
    describe(keyType, function () {
      describe('algorithm', function () {
        testAlgorithm({ keyType, serializedKeyPair })
      })
      describe('generate', function () {
        testGenerate({ keyType })
      })
      describe('export', () => {
        testExport({ keyType })
      })
      describe('sign and verify', function () {
        testSignVerify({ id, serializedKeyPair })
      })
      describe('from', function () {
        testFrom({ id, serializedKeyPair })
      })
      describe('fromJwk/toJwk', () => {
        testJWK({ keyType })
      })
      describe('fromRaw', () => {
        testRaw({ keyType })
      })
    })
  }
})
