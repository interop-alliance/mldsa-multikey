/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import type { ISigner, IVerifier } from '@interop/data-integrity-core'
import { sign, verify } from './mldsa.js'
import type { MldsaPublicKey, MldsaSecretKey } from './types.js'

/**
 * Creates a signer that exposes a `sign` method.
 *
 * @param options {object}
 * @param options.id {string} The key id.
 * @param options.secretKey {MldsaSecretKey} The secret key to sign with.
 * @returns {ISigner} The signer.
 */
export function createSigner({
  id,
  secretKey
}: {
  id: string
  secretKey?: MldsaSecretKey
}): ISigner {
  if (!secretKey) {
    throw new Error('"secretKey" is required for signing.')
  }
  const algorithm = secretKey.algorithm
  return {
    algorithm,
    id,
    async sign({ data }: { data: Uint8Array }) {
      return sign({ secretKey, data })
    }
  }
}

/**
 * Creates a verifier that exposes a `verify` method.
 *
 * @param options {object}
 * @param [options.id] {string} The key id.
 * @param options.publicKey {MldsaPublicKey} The public key to verify with.
 * @returns {IVerifier} The verifier.
 */
export function createVerifier({
  id,
  publicKey
}: {
  id?: string
  publicKey?: MldsaPublicKey
}): IVerifier {
  if (!publicKey) {
    throw new Error('"publicKey" is required for verifying.')
  }
  const algorithm = publicKey.algorithm
  return {
    algorithm,
    id,
    async verify({
      data,
      signature
    }: {
      data: Uint8Array
      signature: Uint8Array
    }) {
      return verify({ publicKey, signature, data })
    }
  }
}
