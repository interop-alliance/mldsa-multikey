/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import { sign, verify } from './mldsa.js'
import type {
  MldsaPublicKey,
  MldsaSecretKey,
  Signer,
  Verifier
} from './types.js'

// exposes sign method
export function createSigner({
  id,
  secretKey
}: {
  id?: string
  secretKey?: MldsaSecretKey
}): Signer {
  if (!secretKey) {
    throw new Error('"secretKey" is required for signing.')
  }
  const algorithm = secretKey.algorithm
  return {
    algorithm,
    id,
    async sign({ data }: { data: Uint8Array } = {} as never) {
      return new Uint8Array(sign({ secretKey, data }))
    }
  }
}

// exposes verify method
export function createVerifier({
  id,
  publicKey
}: {
  id?: string
  publicKey?: MldsaPublicKey
}): Verifier {
  if (!publicKey) {
    throw new Error('"publicKey" is required for verifying.')
  }
  const algorithm = publicKey.algorithm
  return {
    algorithm,
    id,
    async verify(
      {
        data,
        signature
      }: { data: Uint8Array; signature: Uint8Array } = {} as never
    ) {
      return verify({ publicKey, signature, data })
    }
  }
}
