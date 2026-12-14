/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
/**
 * ML-DSA primitives for Node.js. Bundlers swap this module for
 * `crypto-browser.js` through the `browser` field in `package.json`.
 */
export { derivePublicKey, sign, verify } from './crypto-noble.js'
