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

- [`@digitalbazaar/mldsa44-rdfc-2024-cryptosuite`](https://github.com/digitalbazaar/mldsa44-rdfc-2024-cryptosuite)
  `^1.0.0` crypto suite (with
  [`jsonld-signatures`](https://github.com/digitalbazaar/jsonld-signatures)
  `^11.0.0`)
- [`@digitalbazaar/data-integrity`](https://github.com/digitalbazaar/data-integrity)
  `^1.0.0`

See also (related specs):

- [Verifiable Credential Data Integrity](https://w3c.github.io/vc-data-integrity/)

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

### Generating a new public/secret key pair

To generate a new public/secret key pair:

- `{string} [algorithm]` \[Optional\] ML-DSA parameter set used to generate the
  key: `'ML-DSA-44'` (default), `'ML-DSA-65'` or `'ML-DSA-87'`.
- `{string} [id]` \[Optional\] ID for the generated key.
- `{string} [controller]` \[Optional\] Controller URI or DID to initialize the
  generated key. (This will be used to generate `id` if it is not explicitly
  defined.)

```js
import * as MldsaMultikey from '@interop/mldsa-multikey'

const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-44' })
```

### Importing a key pair from storage

To create an instance of a public/secret key pair from data imported from
storage, use `.from()`:

```js
const serializedKeyPair = { ... };

const keyPair = await MldsaMultikey.from(serializedKeyPair);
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
  secretKeyMultibase: 'ulyYbQWUQXUiqckKYr2NHC2E6QrYgnUSZkmu28lnISswW5W8sui0fd84f...'
}
```

### Creating a signer function

In order to perform a cryptographic signature, you need to create a `sign`
function, and then invoke it.

```js
const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-44' })

const { sign } = keyPair.signer()

// data is a Uint8Array of bytes
const data = new TextEncoder().encode('test data goes here')
// Signing also outputs a Uint8Array, which you can serialize to text etc.
const signature = await sign({ data })
```

### Creating a verifier function

In order to verify a cryptographic signature, you need to create a `verify`
function, and then invoke it (passing it the data to verify, and the signature).

```js
const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-44' })

const { verify } = keyPair.verifier()

const valid = await verify({ data, signature })
// true
```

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
