/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */

/**
 * Name of an ML-DSA parameter set.
 */
export type MldsaAlgorithm = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'

/**
 * An in-memory public key.
 */
export interface MldsaPublicKey {
  type: 'public'
  algorithm: MldsaAlgorithm
  _keyBytes: Uint8Array
}

/**
 * An in-memory secret key, which holds the 32-byte seed.
 */
export interface MldsaSecretKey {
  type: 'private'
  algorithm: MldsaAlgorithm
  _seedBytes: Uint8Array
}

/**
 * Either kind of in-memory ML-DSA key.
 */
export type MldsaKey = MldsaPublicKey | MldsaSecretKey

/**
 * A JWK with the "AKP" key type. It holds a public key, a secret key seed, or
 * both.
 */
export type MldsaJwk = {
  kty: 'AKP'
  alg?: MldsaAlgorithm
  key_ops?: string[]
  ext?: boolean
} & ({ pub: string; priv?: string } | { pub?: string; priv: string })

/**
 * The JSON Multikey serialization of a key pair.
 */
export interface SerializedMultikey {
  '@context'?: unknown
  id?: string
  type?: string
  controller?: string
  publicKeyMultibase?: string
  secretKeyMultibase?: string
}

/**
 * A key pair that holds imported key objects.
 */
export interface ImportedKeyPair {
  id?: string
  controller?: string
  publicKey: MldsaPublicKey
  secretKey?: MldsaSecretKey
}

/**
 * The result of an export with `raw: true`.
 */
export interface RawKeyExport {
  publicKey?: Uint8Array
  secretKey?: Uint8Array
}

/**
 * Options for exporting a key pair.
 */
export interface KeyPairExportOptions {
  publicKey?: boolean
  secretKey?: boolean
  includeContext?: boolean
  raw?: boolean
}

/**
 * An object that signs data with a secret key.
 */
export interface Signer {
  algorithm: MldsaAlgorithm
  id?: string
  sign(options: { data: Uint8Array }): Promise<Uint8Array>
}

/**
 * An object that verifies signatures with a public key.
 */
export interface Verifier {
  algorithm: MldsaAlgorithm
  id?: string
  verify(options: { data: Uint8Array; signature: Uint8Array }): Promise<boolean>
}

/**
 * A key pair augmented with metadata and utilities.
 */
export interface MldsaKeyPair extends ImportedKeyPair {
  publicKeyMultibase: string
  secretKeyMultibase?: string
  export(options: KeyPairExportOptions & { raw: true }): Promise<RawKeyExport>
  export(
    options?: KeyPairExportOptions & { raw?: false }
  ): Promise<SerializedMultikey>
  export(
    options: KeyPairExportOptions
  ): Promise<RawKeyExport | SerializedMultikey>
  signer(): Signer
  verifier(): Verifier
  deriveSecret(options?: {
    publicKey?: unknown
    remotePublicKey?: unknown
  }): Promise<never>
}
