/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
/**
 * Known-answer tests against third-party test vectors. The vector files live
 * in `test/vectors/`. Every case runs through the public API, which uses the
 * JavaScript backend in Node.js, and through the browser backend, which uses
 * native WebCrypto ML-DSA where Node.js implements it.
 */
import { readFileSync } from 'node:fs'
import { hexToBytes } from '@noble/hashes/utils.js'
import { base64, base64urlnopad as base64url } from '@scure/base'
import { describe, expect, it } from 'vitest'
import * as native from '../../src/crypto-browser.js'
import * as noble from '../../src/crypto-noble.js'
import * as MldsaMultikey from '../../src/index.js'
import type { MldsaAlgorithm, MldsaJwk } from '../../src/index.js'

/**
 * The directory that holds the vector files.
 */
const VECTORS_URL = new URL('../vectors/', import.meta.url)

/**
 * The supported parameter sets, with the short number used in file names.
 */
const PARAMETER_SETS: { algorithm: MldsaAlgorithm; set: string }[] = [
  { algorithm: 'ML-DSA-44', set: '44' },
  { algorithm: 'ML-DSA-65', set: '65' },
  { algorithm: 'ML-DSA-87', set: '87' }
]

/**
 * The raw public key length of each parameter set, in bytes.
 */
const PUBLIC_KEY_LENGTHS: Record<MldsaAlgorithm, number> = {
  'ML-DSA-44': 1312,
  'ML-DSA-65': 1952,
  'ML-DSA-87': 2592
}

/**
 * The length of the DER header that precedes the raw public key in an ML-DSA
 * SubjectPublicKeyInfo structure, in bytes.
 */
const SPKI_HEADER_LENGTH = 22

/**
 * Reads a vector file as bytes.
 *
 * @param path {string} The file path, relative to `test/vectors/`.
 * @returns {Uint8Array} The file contents.
 */
function readBytes(path: string): Uint8Array {
  return new Uint8Array(readFileSync(new URL(path, VECTORS_URL)))
}

/**
 * Reads and parses a JSON vector file.
 *
 * @param path {string} The file path, relative to `test/vectors/`.
 * @returns {any} The parsed JSON.
 */
function readJson(path: string): any {
  return JSON.parse(readFileSync(new URL(path, VECTORS_URL), 'utf8'))
}

/**
 * Reads a PEM-encoded SubjectPublicKeyInfo file and returns the raw ML-DSA
 * public key it carries.
 *
 * @param options {object}
 * @param options.path {string} The file path, relative to `test/vectors/`.
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @returns {Uint8Array} The raw public key bytes.
 */
function readSpkiPublicKey({
  path,
  algorithm
}: {
  path: string
  algorithm: MldsaAlgorithm
}): Uint8Array {
  const pem = readFileSync(new URL(path, VECTORS_URL), 'utf8')
  const der = base64.decode(pem.replace(/-----[A-Z ]+-----|\s/g, ''))
  const keyLength = PUBLIC_KEY_LENGTHS[algorithm]
  if (der.length !== SPKI_HEADER_LENGTH + keyLength) {
    throw new Error(`Unexpected SPKI length ${der.length} in "${path}".`)
  }
  return der.subarray(SPKI_HEADER_LENGTH)
}

/**
 * Verifies a signature through the public API. A public key that the API
 * refuses to import counts as a failed verification.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @param options.publicKey {Uint8Array} The raw public key bytes.
 * @param options.data {Uint8Array} The signed data.
 * @param options.signature {Uint8Array} The signature bytes.
 * @returns {Promise<boolean>} Whether the signature verified.
 */
async function verifyWithApi({
  algorithm,
  publicKey,
  data,
  signature
}: {
  algorithm: MldsaAlgorithm
  publicKey: Uint8Array
  data: Uint8Array
  signature: Uint8Array
}): Promise<boolean> {
  let keyPair: MldsaMultikey.MldsaKeyPair
  try {
    keyPair = await MldsaMultikey.fromRaw({ algorithm, publicKey })
  } catch {
    return false
  }
  return keyPair.verifier().verify({ data, signature })
}

/**
 * Asserts that both the public API and the browser backend give the expected
 * verification result.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @param options.publicKey {Uint8Array} The raw public key bytes.
 * @param options.data {Uint8Array} The signed data.
 * @param options.signature {Uint8Array} The signature bytes.
 * @param options.expected {boolean} Whether the signature must verify.
 * @returns {Promise<void>} Resolves once both results are checked.
 */
async function expectVerification({
  algorithm,
  publicKey,
  data,
  signature,
  expected
}: {
  algorithm: MldsaAlgorithm
  publicKey: Uint8Array
  data: Uint8Array
  signature: Uint8Array
  expected: boolean
}): Promise<void> {
  expect(
    await verifyWithApi({ algorithm, publicKey, data, signature }),
    'public API'
  ).toBe(expected)
  expect(
    await native.verify({
      publicKey: { type: 'public', algorithm, _keyBytes: publicKey },
      signature,
      data
    }),
    'browser backend'
  ).toBe(expected)
}

/**
 * Asserts that a seed yields the expected public key in both backends and
 * through the public API, and that the resulting key pair signs and verifies.
 *
 * @param options {object}
 * @param options.algorithm {MldsaAlgorithm} The ML-DSA parameter set.
 * @param options.seed {Uint8Array} The 32-byte seed.
 * @param options.publicKey {Uint8Array} The expected raw public key bytes.
 * @returns {Promise<void>} Resolves once all checks pass.
 */
async function expectKeyGeneration({
  algorithm,
  seed,
  publicKey
}: {
  algorithm: MldsaAlgorithm
  seed: Uint8Array
  publicKey: Uint8Array
}): Promise<void> {
  const secretKey = { type: 'private' as const, algorithm, _seedBytes: seed }
  expect(await noble.derivePublicKey({ secretKey })).toEqual(publicKey)
  expect(await native.derivePublicKey({ secretKey })).toEqual(publicKey)

  // importing a JWK with both members checks `pub` against the seed
  const jwk: MldsaJwk = {
    kty: 'AKP',
    alg: algorithm,
    pub: base64url.encode(publicKey),
    priv: base64url.encode(seed)
  }
  const keyPair = await MldsaMultikey.fromJwk({ jwk, secretKey: true })
  const exported = await keyPair.export({
    publicKey: true,
    secretKey: true,
    raw: true
  })
  expect(exported.publicKey).toEqual(publicKey)
  expect(exported.secretKey).toEqual(seed)

  const data = new TextEncoder().encode('known-answer test')
  const signature = await keyPair.didKeySigner().sign({ data })
  await expectVerification({
    algorithm,
    publicKey,
    data,
    signature,
    expected: true
  })
}

describe('test vectors', () => {
  // NIST ACVP key generation vectors for FIPS 204.
  describe('NIST ACVP ML-DSA-keyGen-FIPS204', () => {
    const { testGroups } = readJson(
      'acvp/ML-DSA-keyGen-FIPS204/internalProjection.json'
    )
    for (const group of testGroups) {
      const algorithm: MldsaAlgorithm = group.parameterSet
      describe(algorithm, () => {
        it.each(group.tests as { tcId: number; seed: string; pk: string }[])(
          'tcId $tcId derives the public key from the seed',
          async ({ seed, pk }) => {
            await expectKeyGeneration({
              algorithm,
              seed: hexToBytes(seed),
              publicKey: hexToBytes(pk)
            })
          }
        )
      })
    }
  })

  // RFC 9881 Appendix C: all example keys derive from the seed 000102...1e1f.
  describe('RFC 9881 example keys', () => {
    const seed = Uint8Array.from({ length: 32 }, (_, index) => index)
    it.each(PARAMETER_SETS)(
      '$algorithm derives the example public key',
      async ({ algorithm, set }) => {
        const publicKey = readSpkiPublicKey({
          path: `rfc9881/mldsa${set}.pub.pem`,
          algorithm
        })
        await expectKeyGeneration({ algorithm, seed, publicKey })
      }
    )
  })

  // RFC 9964 Appendix A: example "AKP" JWKs for an all-zero seed.
  describe('RFC 9964 example JWKs', () => {
    const examples: (MldsaJwk & { kid: string; pub: string; priv: string })[] =
      readJson('rfc9964/akp-jwk-examples.json')

    it('covers every parameter set', () => {
      expect(examples.map(example => example.alg)).toEqual(
        PARAMETER_SETS.map(({ algorithm }) => algorithm)
      )
    })

    it.each(examples)(
      '$alg imports and re-exports the JWK',
      async ({ kid: _kid, ...jwk }) => {
        const algorithm = jwk.alg as MldsaAlgorithm
        const seed = base64url.decode(jwk.priv)
        expect(seed).toEqual(new Uint8Array(32))
        await expectKeyGeneration({
          algorithm,
          seed,
          publicKey: base64url.decode(jwk.pub)
        })

        const keyPair = await MldsaMultikey.fromJwk({ jwk, secretKey: true })
        const secretJwk = await MldsaMultikey.toJwk({
          keyPair,
          secretKey: true
        })
        expect(secretJwk).toMatchObject(jwk)
        const publicJwk = await MldsaMultikey.toJwk({ keyPair })
        expect(publicJwk.pub).toBe(jwk.pub)
        expect(publicJwk.priv).toBeUndefined()
      }
    )

    it.each(examples)(
      '$alg rejects a JWK whose "pub" does not match "priv"',
      async ({ kid: _kid, ...jwk }) => {
        const publicKey = base64url.decode(jwk.pub)
        publicKey[0] = (publicKey[0] ?? 0) ^ 0x01
        const mismatched = { ...jwk, pub: base64url.encode(publicKey) }
        await expect(
          MldsaMultikey.fromJwk({ jwk: mismatched, secretKey: true })
        ).rejects.toThrow('does not match')
      }
    )
  })

  // W3C Quantum-Resistant Cryptosuites test vectors. The key file holds the
  // ML-DSA-44 and ML-DSA-65 key pairs. The signed credentials are verified
  // against the published hash data, so no canonicalization is needed here.
  describe('W3C vc-di-quantum-resistant', () => {
    const directory = 'w3c-vc-di-quantum-resistant'
    const keys: Record<
      string,
      {
        publicKeyHex: string
        secretSeedHex: string
        publicKeyMultibase: string
        secretKeyMultibase: string
        secretSeedMultibase: string
      }
    > = readJson(`${directory}/KeysMLDSA.json`)
    const hashData: Record<string, string> = readJson(
      `${directory}/hashing-combined.json`
    )
    const keySets: { algorithm: MldsaAlgorithm; name: string }[] = [
      { algorithm: 'ML-DSA-44', name: 'mldsa44' },
      { algorithm: 'ML-DSA-65', name: 'mldsa65' }
    ]
    const suites: { algorithm: MldsaAlgorithm; suite: string }[] = [
      { algorithm: 'ML-DSA-44', suite: 'mldsa44-jcs-2024' },
      { algorithm: 'ML-DSA-44', suite: 'mldsa44-rdfc-2024' },
      { algorithm: 'ML-DSA-65', suite: 'mldsa65-jcs-2024' },
      { algorithm: 'ML-DSA-65', suite: 'mldsa65-rdfc-2024' }
    ]

    it.each(keySets)(
      '$algorithm derives the public key from the seed',
      async ({ algorithm, name }) => {
        const { secretSeedHex, publicKeyHex } = keys[name]!
        await expectKeyGeneration({
          algorithm,
          seed: hexToBytes(secretSeedHex),
          publicKey: hexToBytes(publicKeyHex)
        })
      }
    )

    it.each(keySets)(
      '$algorithm imports and re-exports the Multikey',
      async ({ algorithm, name }) => {
        const {
          publicKeyHex,
          secretSeedHex,
          publicKeyMultibase,
          secretKeyMultibase,
          secretSeedMultibase
        } = keys[name]!
        // the expanded `secretKeyMultibase` is ignored when a seed is given
        const keyPair = await MldsaMultikey.from({
          key: {
            type: 'Multikey',
            publicKeyMultibase,
            secretKeyMultibase,
            secretSeedMultibase
          }
        })
        expect(keyPair.publicKey.algorithm).toBe(algorithm)
        expect(keyPair.publicKeyMultibase).toBe(publicKeyMultibase)
        expect(keyPair.secretSeedMultibase).toBe(secretSeedMultibase)

        const exported = await keyPair.export({
          publicKey: true,
          secretKey: true
        })
        expect(exported.publicKeyMultibase).toBe(publicKeyMultibase)
        expect(exported.secretSeedMultibase).toBe(secretSeedMultibase)
        expect(exported).not.toHaveProperty('secretKeyMultibase')

        const raw = await keyPair.export({
          publicKey: true,
          secretKey: true,
          raw: true
        })
        expect(raw.publicKey).toEqual(hexToBytes(publicKeyHex))
        expect(raw.secretKey).toEqual(hexToBytes(secretSeedHex))
      }
    )

    it.each(keySets)(
      '$algorithm rejects the expanded secret key without a seed',
      async ({ name }) => {
        const { publicKeyMultibase, secretKeyMultibase } = keys[name]!
        await expect(
          MldsaMultikey.from({
            key: { type: 'Multikey', publicKeyMultibase, secretKeyMultibase }
          })
        ).rejects.toThrow('An expanded "secretKeyMultibase" is not supported.')
      }
    )

    it.each(suites)(
      'verifies the $suite proof over the published hash data',
      async ({ algorithm, suite }) => {
        const {
          proof: { verificationMethod, proofValue }
        }: { proof: { verificationMethod: string; proofValue: string } } =
          readJson(`${directory}/signed-${suite}.json`)
        const publicKeyMultibase = verificationMethod.slice('did:key:'.length)
        const keyPair = await MldsaMultikey.from({
          key: { type: 'Multikey', publicKeyMultibase }
        })
        const { publicKey } = await keyPair.export({
          publicKey: true,
          raw: true
        })
        expect(proofValue[0]).toBe('u')
        const signature = base64url.decode(proofValue.slice(1))
        const data = hexToBytes(hashData[suite]!)
        await expectVerification({
          algorithm,
          publicKey: publicKey!,
          data,
          signature,
          expected: true
        })

        const tampered = new Uint8Array(data)
        tampered[0] = (tampered[0] ?? 0) ^ 0x01
        await expectVerification({
          algorithm,
          publicKey: publicKey!,
          data: tampered,
          signature,
          expected: false
        })
      }
    )
  })

  // Project Wycheproof verification vectors. This library signs and verifies
  // with an empty context only. A case with a non-empty context is run when
  // the vector marks it valid, and it must then fail here. Invalid cases with
  // a context are skipped.
  describe('Wycheproof mldsa_*_verify_test', () => {
    for (const { algorithm, set } of PARAMETER_SETS) {
      const { testGroups } = readJson(
        `wycheproof/mldsa_${set}_verify_test.json`
      )
      describe(algorithm, () => {
        for (const group of testGroups) {
          const publicKey = hexToBytes(group.publicKey)
          for (const test of group.tests) {
            const hasContext = !!test.ctx
            if (hasContext && test.result !== 'valid') {
              continue
            }
            const expected = test.result === 'valid' && !hasContext
            it(`tcId ${test.tcId} ${expected ? 'verifies' : 'is rejected'}: ${test.comment}`, async () => {
              await expectVerification({
                algorithm,
                publicKey,
                data: hexToBytes(test.msg),
                signature: hexToBytes(test.sig),
                expected
              })
            })
          }
        }
      })
    }
  })

  // The pq-sign-vectors corpus, produced with OpenSSL.
  describe('pq-sign-vectors (OpenSSL)', () => {
    describe('signed artifacts', () => {
      const artifacts = [
        {
          name: 'cbom',
          input: 'cbom.canonical.json',
          tampered: 'cbom.tampered.json'
        },
        {
          name: 'intoto',
          input: 'intoto.pae.bin',
          tampered: 'intoto.pae.tampered.bin'
        },
        {
          name: 'model',
          input: 'model.canonical.json',
          tampered: 'model.tampered.json'
        }
      ]
      for (const { algorithm, set } of PARAMETER_SETS) {
        const directory = 'pq-sign-vectors/vectors'
        const publicKey = readSpkiPublicKey({
          path: `${directory}/mldsa${set}.pub.pem`,
          algorithm
        })
        const otherSet = set === '44' ? '65' : '44'
        const otherAlgorithm = `ML-DSA-${otherSet}` as MldsaAlgorithm
        describe.each(artifacts)(`${algorithm} $name`, artifact => {
          const signature = readBytes(
            `${directory}/${artifact.name}.mldsa${set}.sig`
          )
          const data = readBytes(`${directory}/${artifact.input}`)

          it('verifies the genuine signature', async () => {
            await expectVerification({
              algorithm,
              publicKey,
              data,
              signature,
              expected: true
            })
          })

          it('rejects the signature over the tampered input', async () => {
            await expectVerification({
              algorithm,
              publicKey,
              data: readBytes(`${directory}/${artifact.tampered}`),
              signature,
              expected: false
            })
          })

          it(`rejects the signature under the ${otherAlgorithm} key`, async () => {
            await expectVerification({
              algorithm: otherAlgorithm,
              publicKey: readSpkiPublicKey({
                path: `${directory}/mldsa${otherSet}.pub.pem`,
                algorithm: otherAlgorithm
              }),
              data,
              signature,
              expected: false
            })
          })
        })
      }
    })

    describe('ML-DSA-65 reject vectors', () => {
      const algorithm: MldsaAlgorithm = 'ML-DSA-65'
      const directory = 'pq-sign-vectors/reject-vectors'
      const publicKey = readSpkiPublicKey({
        path: `${directory}/pk.pem`,
        algorithm
      })
      const data = readBytes(`${directory}/message.bin`)

      it('verifies valid.sig', async () => {
        await expectVerification({
          algorithm,
          publicKey,
          data,
          signature: readBytes(`${directory}/valid.sig`),
          expected: true
        })
      })

      it.each([
        'reject_flip_ctilde',
        'reject_truncated',
        'reject_extended',
        'reject_hint_over_omega',
        'reject_hint_noncanonical',
        'reject_z_extreme'
      ])('rejects %s.sig', async name => {
        await expectVerification({
          algorithm,
          publicKey,
          data,
          signature: readBytes(`${directory}/${name}.sig`),
          expected: false
        })
      })
    })

    // Records with an empty context are checked as stated. A signature made
    // with a non-empty context must fail here, since this library verifies
    // with an empty context. The context mismatch records need a context
    // parameter to mean anything, so they are skipped.
    describe('context vectors', () => {
      const records: {
        scheme: MldsaAlgorithm
        name: string
        expected: string
        context: string
        public_key: string
        message: string
        signature: string
      }[] = readJson('pq-sign-vectors/ml-dsa-context/vectors.json')

      for (const record of records) {
        const hasContext = record.context !== ''
        if (hasContext && record.expected !== 'valid') {
          continue
        }
        const expected = record.expected === 'valid' && !hasContext
        it(`${record.scheme} ${expected ? 'verifies' : 'rejects'}: ${record.name}`, async () => {
          await expectVerification({
            algorithm: record.scheme,
            publicKey: hexToBytes(record.public_key),
            data: hexToBytes(record.message),
            signature: hexToBytes(record.signature),
            expected
          })
        })
      }
    })
  })
})
