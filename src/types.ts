/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */

import type {
  AbstractKeyPair,
  ILDContext,
  IPublicJWK,
  IPublicMultikey,
  ISigner,
  ISecretJWK
} from '@interop/data-integrity-core'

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
 * A permissive, internal shape for a key document. Every field is optional, so
 * it can hold a partially built export or a key document that awaits
 * validation. It is not part of the public API. Consumers should use the strict
 * `MldsaMultikeyDocument`, `IPublicMultikey` or `IMultikeyPair` types from
 * `@interop/data-integrity-core`.
 */
export interface KeyDocument {
  '@context'?: ILDContext
  id?: string
  type?: string
  controller?: string
  revoked?: string
  publicKeyMultibase?: string
  // the 32-byte seed, with a `-priv-seed` multicodec header
  secretSeedMultibase?: string
  // the expanded secret key; accepted on input only so it can be rejected
  secretKeyMultibase?: string
  // present on `JsonWebKey` documents; the import path checks for an AKP JWK
  // `MldsaJwk` is the looser AKP type that `toJwk()` returns
  publicKeyJwk?: IPublicJWK | ISecretJWK | MldsaJwk
}

/**
 * A serialized ML-DSA Multikey. The secret key, when present, is the 32-byte
 * seed in `secretSeedMultibase`.
 */
export type MldsaMultikeyDocument = IPublicMultikey & {
  secretSeedMultibase?: string
}

/**
 * A key pair that holds imported key objects.
 */
export interface ImportedKeyPair {
  id?: string
  controller?: string
  revoked?: string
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
 * A key pair augmented with metadata and utilities. It extends the shared
 * `AbstractKeyPair` contract from `@interop/data-integrity-core` with the
 * in-memory ML-DSA key material. The plain objects this library builds satisfy
 * that contract structurally.
 */
export interface MldsaKeyPair extends AbstractKeyPair, ImportedKeyPair {
  publicKeyMultibase: string
  secretSeedMultibase?: string
  export(
    options?: KeyPairExportOptions & { raw?: false }
  ): Promise<MldsaMultikeyDocument>
  export(options: KeyPairExportOptions & { raw: true }): Promise<RawKeyExport>
  export(
    options: KeyPairExportOptions
  ): Promise<RawKeyExport | MldsaMultikeyDocument>
  /**
   * Returns a signer identified under the key's own `did:key`. The signer's
   * `id` is `did:key:<publicKeyMultibase>#vm`. The key pair is not modified.
   */
  didKeySigner(): ISigner
  deriveSecret(options?: {
    publicKey?: unknown
    remotePublicKey?: unknown
  }): Promise<never>
}
