/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */

// ML-DSA parameter set names
export type MldsaAlgorithm = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'

// in-memory public key
export interface MldsaPublicKey {
  type: 'public'
  algorithm: MldsaAlgorithm
  _keyBytes: Uint8Array
}

// in-memory secret key (expanded key bytes plus the 32-byte seed)
export interface MldsaSecretKey {
  type: 'private'
  algorithm: MldsaAlgorithm
  _keyBytes: Uint8Array
  _seedBytes: Uint8Array
}

export type MldsaKey = MldsaPublicKey | MldsaSecretKey

// JWK with the "AKP" key type
export interface MldsaJwk {
  kty: string
  alg?: string
  key_ops?: string[]
  ext?: boolean
  pub?: string
  priv?: string
}

// JSON Multikey serialization of a key pair
export interface SerializedMultikey {
  '@context'?: unknown
  id?: string
  type?: string
  controller?: string
  publicKeyMultibase?: string
  secretKeyMultibase?: string
}

// key pair holding imported key objects
export interface ImportedKeyPair {
  id?: string
  controller?: string
  publicKey: MldsaPublicKey
  secretKey?: MldsaSecretKey
}

// result of a `raw: true` export
export interface RawKeyExport {
  publicKey?: Uint8Array
  secretKey?: Uint8Array
}

export interface KeyPairExportOptions {
  publicKey?: boolean
  secretKey?: boolean
  includeContext?: boolean
  raw?: boolean
}

export interface Signer {
  algorithm: MldsaAlgorithm
  id?: string
  sign(options: { data: Uint8Array }): Promise<Uint8Array>
}

export interface Verifier {
  algorithm: MldsaAlgorithm
  id?: string
  verify(options: { data: Uint8Array; signature: Uint8Array }): Promise<boolean>
}

// key pair augmented with metadata and utilities
export interface MldsaKeyPair extends ImportedKeyPair {
  publicKeyMultibase: string
  secretKeyMultibase?: string
  export(options: KeyPairExportOptions & { raw: true }): Promise<RawKeyExport>
  export(options?: KeyPairExportOptions): Promise<SerializedMultikey>
  signer(): Signer
  verifier(): Verifier
  deriveSecret(options?: {
    publicKey?: unknown
    remotePublicKey?: unknown
  }): Promise<never>
}
