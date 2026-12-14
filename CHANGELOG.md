# @interop/mldsa-multikey ChangeLog

## 2.4.1 - TBD

### Changed

- Document that a `generate()` seed is used directly as the FIPS 204 key
  generation seed, and should not be reused across parameter sets or algorithms.

## 2.4.0 - 2026-12-13

### Added

- Export `MldsaKeyPairClass`, the suite contract a did:key driver registers
  (`multibaseHeaders`, `from()` and `generate()`). Its headers are `ukC`, `ukS`
  and `uki`, for ML-DSA-44, ML-DSA-65 and ML-DSA-87.
- Every `MldsaKeyPair` has a `didKeyFragment` property, `'vm'`. It is the
  fragment of the key's verification method id under its own did:key.

## 2.3.0 - 2026-12-13

### Added

- Export `isSupportedAlgorithm()`, which reports whether a string names a
  supported ML-DSA parameter set.
- Export the public key multicodec headers
  `MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER`, `MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER`
  and `MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER`.

## 2.2.0 - 2026-12-13

### Added

- `generate()` takes an optional 32-byte `seed`, and generates the key pair from
  it instead of from a random seed.

## 2.1.0 - 2026-12-13

### Added

- Export `publicKeyMultibaseToKeyId()`, which derives the short `zQm...` key id
  fragment from a `publicKeyMultibase`.

## 2.0.1 - 2026-12-13

### Added

- Known-answer tests against the W3C Quantum-Resistant Cryptosuites test
  vectors.
- Import keys in base58btc, base16, base64 and padded base64url multibase
  encodings, in addition to base64url. Exports still use base64url.
- Derive the `#vm` key `id` when the `controller` is the key's own did:key in
  any supported multibase encoding.

### Changed

- **BREAKING**: Serialize the seed as `secretSeedMultibase` instead of
  `secretKeyMultibase`, to match the W3C Quantum-Resistant Cryptosuites test
  vectors. A key with an expanded `secretKeyMultibase` and no seed is rejected.
- Upgrade `@interop/data-integrity-core` to 8.14.0. `export()` can return its
  `IMultikeySeedPair` type.

## 2.0.0 - 2026-12-13

### Added

- Use native WebCrypto ML-DSA in browsers that support it. Other browsers load
  the JavaScript implementation on demand.
- React Native support, via the `react-native` field in `package.json`. Requires
  the `react-native-get-random-values` polyfill (optional `peerDependency`).
- Known-answer tests against NIST ACVP, Project Wycheproof, RFC 9881, RFC 9964
  and OpenSSL-produced test vectors (`test/vectors/`).
- README section on the ML-DSA parameter sets.
- Export the `ALGORITHM` constant with the supported parameter set names.
- `didKeySigner()`: returns a signer whose `id` is
  `did:key:<publicKeyMultibase>#vm`. Works for a key pair without an `id`.

### Changed

- **BREAKING**: Require Node.js >= 24.
- **BREAKING**: Rename package to `@interop/mldsa-multikey`.
- Convert source to TypeScript; publish built `dist/` with type declarations.
- Use `@scure/base` for base58 and base64url encoding.
- Upgrade `@noble/post-quantum` to 0.8.0 and `@noble/hashes` to 2.5.0.
- **BREAKING**: `MldsaSecretKey` objects hold only the 32-byte seed
  (`_seedBytes`). The expanded secret key bytes (`_keyBytes`) are no longer
  stored on the key object.
- **BREAKING**: `export({ secretKey: true, raw: true })` returns the 32-byte
  seed instead of the expanded secret key. The result can be passed to
  `fromRaw()`.
- Switch to pnpm, vitest and playwright; adopt eslint 10 and prettier 3.
- **BREAKING**: Use the shared types from `@interop/data-integrity-core@8.13.0`.
  `signer()` returns `ISigner`, `verifier()` returns `IVerifier` and `export()`
  returns `IMultikeyDocument`. The `Signer`, `Verifier` and `SerializedMultikey`
  types are no longer exported.
- `MldsaKeyPair` extends `AbstractKeyPair`, and gains the `fingerprint()` and
  `verifyFingerprint()` methods.
- **BREAKING**: `signer()` throws if the key pair has no `id`.
- **BREAKING**: When the `controller` is the key's own did:key
  (`did:key:<publicKeyMultibase>`), the derived key `id` uses the `#vm`
  fragment.

### Fixed

- Importing a public key of the wrong length for its parameter set now throws a
  `TypeError`. This applies to `from()`, `fromJwk()` and `fromRaw()`.
- `export({ raw: true, secretKey: true })` on a key pair with no secret key
  returns a result without `secretKey`. It used to throw an unrelated error.
- `from()` and `fromRaw()` throw a `TypeError` if the secret key does not belong
  to the public key.
- `fromJwk()` accepts a JWK with `priv` and no `pub`, and derives the public
  key. A JWK with neither throws `JWK missing "pub" field.`
- The `revoked` timestamp of a key document is kept on import and written on
  export. `fromJwk()` takes a `revoked` option.
- README: the `from()` example passes the key document as `{ key }`.

## 1.0.0 - 2026-05-26

### Added

- Initial version.
