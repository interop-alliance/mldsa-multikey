# @interop/mldsa-multikey ChangeLog

## 2.0.0 - TBD

### Added

- Use native WebCrypto ML-DSA in browsers that support it. Other browsers load
  the JavaScript implementation on demand.
- React Native support, via the `react-native` field in `package.json`. Requires
  the `react-native-get-random-values` polyfill (optional `peerDependency`).
- Known-answer tests against NIST ACVP, Project Wycheproof, RFC 9881, RFC 9964
  and OpenSSL-produced test vectors (`test/vectors/`).
- README section on the ML-DSA parameter sets.
- Export the `ALGORITHM` constant with the supported parameter set names.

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

### Fixed

- Importing a public key of the wrong length for its parameter set now throws a
  `TypeError`. This applies to `from()`, `fromJwk()` and `fromRaw()`.
- `export({ raw: true, secretKey: true })` on a key pair with no secret key
  returns a result without `secretKey`. It used to throw an unrelated error.

## 1.0.0 - 2026-05-26

### Added

- Initial version.
