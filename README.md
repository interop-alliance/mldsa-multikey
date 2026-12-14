# ML-DSA Multikey Library _(@interop/mldsa-multikey)_

[![CI](https://github.com/interop-alliance/mldsa-multikey/actions/workflows/ci.yml/badge.svg)](https://github.com/interop-alliance/mldsa-multikey/actions/workflows/ci.yml)
[![NPM Version](https://img.shields.io/npm/v/@interop/mldsa-multikey.svg)](https://npm.im/@interop/mldsa-multikey)

> TypeScript/JavaScript library for generating and working with MldsaMultikey
> key pairs.

## Table of Contents

- [Background](#background)
- [Security](#security)
- [Install](#install)
- [Usage](#usage)
- [Contribute](#contribute)
- [Commercial Support](#commercial-support)
- [License](#license)

## Background

For use with:

- [`@interop/mldsa-cryptosuite`](https://github.com/interop-alliance/mldsa-cryptosuite)

See also (related specs):

- [Verifiable Credential Data Integrity](https://www.w3.org/TR/vc-data-integrity-1.1/)
- [Quantum Resistant Cryptosuites](https://www.w3.org/TR/vc-di-quantum-resistant-1.0/)

### Differences from upstream

This library is a fork of
[`@digitalbazaar/mldsa-multikey`](https://github.com/digitalbazaar/mldsa-multikey)
`1.0.0`. It differs from upstream in these ways:

- Converted to TypeScript, and publishes type declarations.
- Updated to the latest `@noble/post-quantum` and `@noble/hashes`. Base58 and
  base64url encoding now come from `@scure/base`.
- Uses native WebCrypto ML-DSA in browsers that support it, and adds React
  Native support. See [Platform support](#platform-support).
- Tested against vectors from NIST ACVP, Project Wycheproof, RFC 9881, RFC 9964,
  OpenSSL and the W3C Quantum-Resistant Cryptosuites. See
  [Test vectors](#test-vectors).
- Shares its key pair, signer and verifier types with
  [`@interop/data-integrity-core`](https://github.com/interop-alliance/data-integrity-core).
  `MldsaKeyPair` gains `fingerprint()`, `verifyFingerprint()` and
  `didKeySigner()`.
- Secret key objects hold only the 32-byte seed. A raw secret key export returns
  that seed, which `fromRaw()` accepts.
- A Multikey export carries the seed as `secretSeedMultibase`. There is no
  `secretKeyMultibase`.
- Imports keys in any supported multibase encoding, such as base58btc.
- A key whose `controller` is its own did:key gets an `id` with the `#vm`
  fragment.
- Rejects public keys of the wrong length for their parameter set on import.
- Exports the `ALGORITHM` constant with the supported parameter set names.
- Requires Node.js 24 or later.

## Security

As with most security- and cryptography-related tools, the overall security of
your system will largely depend on your design decisions.

## Install

- Node.js 24+ is required.
- This package is built with [pnpm](https://pnpm.io/).

To install from NPM:

https://www.npmjs.com/package/@interop/mldsa-multikey

```sh
npm install @interop/mldsa-multikey
```

### Platform support

The library is isomorphic. The ML-DSA implementation is selected per platform
through the `browser` and `react-native` fields in `package.json`:

- Node.js uses the JavaScript implementation from [`@noble/post-quantum`][].
- Browsers use the native WebCrypto ML-DSA implementation when one is available
  (Chrome, Edge and other Chromium browsers, version 160 and later). Other
  browsers load the JavaScript implementation on demand.
- React Native uses the JavaScript implementation.

Signatures and keys are interoperable across all three.

[`@noble/post-quantum`]: https://github.com/paulmillr/noble-post-quantum

### React Native

The library uses the Web Crypto `crypto.getRandomValues()` API to generate key
material and signing randomness, which React Native does not provide natively.
Consumers must install the [`react-native-get-random-values`][] polyfill and
import it once, before any `@interop/mldsa-multikey` code runs (typically at the
very top of your app entry, e.g. `index.js`):

```sh
npm install react-native-get-random-values
```

```js
// must be the first import in your app entry
import 'react-native-get-random-values'
```

It is declared as an optional `peerDependency`.

[`react-native-get-random-values`]:
  https://github.com/LinusU/react-native-get-random-values

### Development

To install locally (for development):

```sh
git clone https://github.com/interop-alliance/mldsa-multikey.git
cd mldsa-multikey
pnpm install
```

## Usage

### Algorithms and parameter sets

ML-DSA (Module-Lattice-Based Digital Signature Algorithm) is the post-quantum
signature scheme standardized by NIST in
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). It was previously known
as CRYSTALS-Dilithium. FIPS 204 defines three parameter sets, and this library
supports all of them. The `algorithm` option takes the parameter set name.

| Parameter set | NIST security level             | Public key  | Expanded private key | Signature   |
| ------------- | ------------------------------- | ----------- | -------------------- | ----------- |
| `ML-DSA-44`   | Category 2 (~128-bit classical) | 1,312 bytes | 2,560 bytes          | 2,420 bytes |
| `ML-DSA-65`   | Category 3 (~192-bit classical) | 1,952 bytes | 4,032 bytes          | 3,309 bytes |
| `ML-DSA-87`   | Category 5 (~256-bit classical) | 2,592 bytes | 4,896 bytes          | 4,627 bytes |

Choosing a parameter set:

- `ML-DSA-44` is the default. It has the smallest keys and signatures, and the
  fastest operations.
- `ML-DSA-65` sits between the two in both size and security level.
- `ML-DSA-87` gives the largest security margin. Its keys and signatures are
  roughly twice the size of `ML-DSA-44`.

The NIST categories compare the cost of an attack to a well-known problem.
Category 2 is at least as hard as finding a SHA-256 collision. Category 3 is at
least as hard as an AES-192 key search, and Category 5 as an AES-256 key search.

The names are also exported as the `ALGORITHM` constant (`ALGORITHM.MLDSA44`,
`ALGORITHM.MLDSA65`, `ALGORITHM.MLDSA87`). `Object.values(ALGORITHM)` lists the
supported sets. `isSupportedAlgorithm(name)` reports whether a string is one of
them.

The two-byte multicodec header of each set's public key is exported as
`MULTICODEC_MLDSA44_PUBLIC_KEY_HEADER`, `MULTICODEC_MLDSA65_PUBLIC_KEY_HEADER`
and `MULTICODEC_MLDSA87_PUBLIC_KEY_HEADER`. A decoded `publicKeyMultibase`
starts with the header of its parameter set.

A key pair works with one parameter set only. A signature made with one set does
not verify under a key from another.

Notes on how this library uses ML-DSA:

- The secret key is stored and exported as the 32-byte seed from FIPS 204 key
  generation, for every parameter set. The expanded private key in the table
  above is derived from the seed when signing, and is not exported.
- Signing uses pure ML-DSA with an empty context string. The pre-hash variant
  (HashML-DSA) and non-empty contexts are not supported.
- Signing is randomized ("hedged"), so signing the same data twice gives two
  different signatures. Both verify.
- `publicKeyMultibase` and `secretSeedMultibase` are exported as base64url
  multibase values (`u` prefix). Each carries a multicodec header that
  identifies the parameter set, so `from()` needs no `algorithm` option.
- `from()` also accepts keys in base58btc (`z`), base16 (`f`), base64 (`m`, `M`)
  and padded base64url (`U`).
- The seed is serialized as `secretSeedMultibase`, as in the W3C
  [Quantum-Resistant Cryptosuites](https://w3c.github.io/vc-di-quantum-resistant/)
  test vectors. There, `secretKeyMultibase` holds the expanded private key.
  `from()` ignores that property when a seed is present, and rejects a key that
  has it without a seed.

### Generating a new public/secret key pair

To generate a new public/secret key pair:

- `{string} [algorithm]` \[Optional\] ML-DSA parameter set used to generate the
  key: `'ML-DSA-44'` (default), `'ML-DSA-65'` or `'ML-DSA-87'`.
- `{Uint8Array} [seed]` \[Optional\] 32-byte secret key seed to generate the key
  from. It is used directly as the FIPS 204 key generation seed, with no key
  derivation, and the same bytes serve every parameter set. A random seed is
  used if omitted. The same seed and parameter set always give the same key
  pair.
- `{string} [id]` \[Optional\] ID for the generated key.
- `{string} [controller]` \[Optional\] Controller URI or DID to initialize the
  generated key. (This will be used to generate `id` if it is not explicitly
  defined.)

```js
import * as MldsaMultikey from '@interop/mldsa-multikey'

const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-44' })
```

To generate a key pair with the highest security level, and set its controller:

```js
const keyPair = await MldsaMultikey.generate({
  algorithm: 'ML-DSA-87',
  controller: 'did:example:1234'
})

keyPair.publicKey.algorithm
// 'ML-DSA-87'
keyPair.id
// 'did:example:1234#zQm...'
```

To generate a key pair from a seed:

```js
const seed = crypto.getRandomValues(new Uint8Array(32))

const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-65', seed })
```

Do not use the same seed for more than one parameter set, or for a key of
another algorithm. Derive a separate seed for each.

The caller is responsible for this separation. The `@interop` did CLI is one
example. It derives each ML-DSA seed with HKDF-SHA256, an empty salt, 32 bytes
of output, and the info string `ml-dsa-44-key-derivation`,
`ml-dsa-65-key-derivation` or `ml-dsa-87-key-derivation`.

See [Algorithms and parameter sets](#algorithms-and-parameter-sets) for how to
choose between them.

### Importing a key pair from storage

To create an instance of a public/secret key pair from data imported from
storage, use `.from()`:

```js
const serializedKeyPair = { ... };

const keyPair = await MldsaMultikey.from({key: serializedKeyPair});
```

### Exporting the public key only

To export just the public key of a pair:

```js
await keyPair.export({publicKey: true});
// ->
{
  type: 'Multikey',
  id: 'did:example:1234#zQmartQdEuERvHcqLnjGTiNkCfAW7LqvLBEofCnETp6FtNp',
  controller: 'did:example:1234',
  publicKeyMultibase: 'ukCQbQWUQXUiqckKYr2NHC2E6QrYgnUSZkmu28lnISswW5fHA1E4JJYb...'
}
```

### Exporting the full public-secret key pair

To export the full key pair, including secret key (warning: this should be a
carefully considered operation, best left to dedicated Key Management Systems):

```js
await keyPair.export({publicKey: true, secretKey: true});
// ->
{
  type: 'Multikey',
  id: 'did:example:1234#zQmartQdEuERvHcqLnjGTiNkCfAW7LqvLBEofCnETp6FtNp',
  controller: 'did:example:1234',
  publicKeyMultibase: 'ukCQbQWUQXUiqckKYr2NHC2E6QrYgnUSZkmu28lnISswW5fHA1E4JJYb...',
  secretSeedMultibase: 'umiacJostvb0Soq6sz6uPIuJnHRGsrU1bqvJEaIEdWJVjwQ'
}
```

### Creating a signer function

In order to perform a cryptographic signature, you need to create a `sign`
function, and then invoke it.

```js
const keyPair = await MldsaMultikey.generate({
  controller: 'did:example:1234',
  algorithm: 'ML-DSA-87'
})

const { sign } = keyPair.signer()

// data is a Uint8Array of bytes
const data = new TextEncoder().encode('test data goes here')
// Signing also outputs a Uint8Array, which you can serialize to text etc.
const signature = await sign({ data })

signature.length
// 4627 (an ML-DSA-87 signature)
```

`signer()` throws if the key pair has no `id`. The `id` is set at import, or
derived from the `controller` option. To sign with a key pair that has no `id`,
use `didKeySigner()`. Its signer `id` is `did:key:<publicKeyMultibase>#vm`.

```js
// no `id` or `controller` is given, so `keyPair.id` is undefined
const keyPair = await MldsaMultikey.generate()

const { id, sign } = keyPair.didKeySigner()

id
// 'did:key:u...#vm'

const data = new TextEncoder().encode('test data goes here')
const signature = await sign({ data })

const { verify } = keyPair.verifier()
await verify({ data, signature })
// true
```

The key pair itself is not modified. A key pair that does have an `id` can also
call `didKeySigner()` to sign as its did:key instead.

The same `#vm` id is derived when the `controller` is the key's own did:key
(`did:key:<publicKeyMultibase>`) and no `id` is given. The key bytes are
compared, so the did:key may use another multibase encoding than the key, such
as base58btc. For any other controller, the derived `id` fragment is a
base58btc-encoded SHA-256 multihash of the public key (`#zQm...`).

The same fragment is available from `publicKeyMultibaseToKeyId()`. It is a short
identifier for a key whose `publicKeyMultibase` is too long to use directly,
such as in a file name.

```js
import { publicKeyMultibaseToKeyId } from '@interop/mldsa-multikey'

publicKeyMultibaseToKeyId({ publicKeyMultibase: keyPair.publicKeyMultibase })
// 'zQm...'
```

### Creating a verifier function

In order to verify a cryptographic signature, you need to create a `verify`
function, and then invoke it (passing it the data to verify, and the signature).

```js
// keyPair, data and signature come from the signing example above
const { verify } = keyPair.verifier()

const valid = await verify({ data, signature })
// true
```

### Using with a did:key driver

`MldsaKeyPairClass` is the suite contract that a did:key driver registers. Its
`multibaseHeaders` are `ukC`, `ukS` and `uki`, the base64url prefixes of
ML-DSA-44, ML-DSA-65 and ML-DSA-87 public keys. Its `from()` imports a
public-only key pair from a `publicKeyMultibase`, and its `generate` is
`generate()`.

```js
import { driver } from '@interop/did-method-key'
import { MldsaKeyPairClass } from '@interop/mldsa-multikey'

const didKeyDriver = driver()
didKeyDriver.use({ keyPairClass: MldsaKeyPairClass })

const { didDocument } = await didKeyDriver.generate({
  algorithm: 'ML-DSA-65'
})

const did = didDocument.id
// 'did:key:uk...'
const resolved = await didKeyDriver.get({ did })
```

Every key pair has a `didKeyFragment` property, `'vm'`. The driver reads it to
build the verification method id `<did>#vm`, in place of the long key
fingerprint.

### Test vectors

The test suite checks the library against third-party vectors: NIST ACVP key
generation vectors, Project Wycheproof verification vectors, the example keys
from RFC 9881 and RFC 9964, signatures produced by OpenSSL, and the W3C
Quantum-Resistant Cryptosuites keys and signed credentials. See
[test/vectors/README.md](test/vectors/README.md) for the sources.

## Contribute

PRs accepted.

See [CONTRIBUTING.md](CONTRIBUTING.md) -- code style and contribution
conventions.

If editing the Readme, please conform to the
[standard-readme](https://github.com/RichardLitt/standard-readme) specification.

## Commercial Support

Commercial support for this library is available upon request from Digital
Bazaar: support@digitalbazaar.com

## License

[New BSD License (3-clause)](LICENSE) © 2026 Digital Bazaar, Typescript
conversion by Interop Alliance.
