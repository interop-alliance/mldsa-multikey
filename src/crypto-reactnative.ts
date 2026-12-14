/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
/**
 * ML-DSA primitives for React Native. Uses the JavaScript implementation,
 * since React Native has no WebCrypto ML-DSA support.
 */

// React Native MUST provide "crypto.getRandomValues"
if (typeof globalThis.crypto?.getRandomValues === 'undefined') {
  throw new Error('Environment does not provide "crypto.getRandomValues".')
}

export { derivePublicKey, sign, verify } from './crypto-noble.js'
