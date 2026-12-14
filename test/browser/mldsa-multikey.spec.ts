import { test, expect } from '@playwright/test'

// Smoke test: loads the built bundle in a real browser and exercises a core
// generate + sign + verify path.
test('MldsaMultikey generates, signs and verifies in the browser', async ({
  page
}) => {
  await page.goto('/test/index.html')
  const result = await page.evaluate(async () => {
    // @ts-expect-error -- runtime-only browser path served by Vite
    const MldsaMultikey = await import('/dist/index.js')
    const keyPair = await MldsaMultikey.generate({ algorithm: 'ML-DSA-44' })
    const data = new TextEncoder().encode('test data goes here')
    const signature = await keyPair.signer().sign({ data })
    return keyPair.verifier().verify({ data, signature })
  })
  expect(result).toBe(true)
})

// Exercises the browser backend directly, and checks that it interoperates
// with the JavaScript implementation. Chromium must use native WebCrypto
// ML-DSA. Firefox has none, so there the backend must use the JavaScript
// fallback.
for (const algorithm of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
  test(`browser backend ${algorithm} interoperates with JavaScript`, async ({
    page,
    browserName
  }) => {
    await page.goto('/test/index.html')
    const result = await page.evaluate(async algorithm => {
      // @ts-expect-error -- runtime-only browser path served by Vite
      const native = await import('/dist/crypto-browser.js')
      // @ts-expect-error -- runtime-only browser path served by Vite
      const noble = await import('/dist/crypto-noble.js')
      const seed = globalThis.crypto.getRandomValues(new Uint8Array(32))
      const data = new TextEncoder().encode('test data goes here')
      const secretKey = { type: 'private', algorithm, _seedBytes: seed }
      const publicKey = {
        type: 'public',
        algorithm,
        _keyBytes: await native.derivePublicKey({ algorithm, seed })
      }
      const nobleKeyBytes = await noble.derivePublicKey({ algorithm, seed })
      const nativeSignature = await native.sign({ secretKey, data })
      const nobleSignature = await noble.sign({ secretKey, data })
      return {
        supported: await native.isNativeSupported({ algorithm }),
        samePublicKey:
          publicKey._keyBytes.length === nobleKeyBytes.length &&
          publicKey._keyBytes.every(
            (byte: number, index: number) => byte === nobleKeyBytes[index]
          ),
        nobleVerifiesNative: await noble.verify({
          publicKey,
          signature: nativeSignature,
          data
        }),
        nativeVerifiesNoble: await native.verify({
          publicKey,
          signature: nobleSignature,
          data
        }),
        rejectsShortSignature: !(await native.verify({
          publicKey,
          signature: nativeSignature.slice(1),
          data
        }))
      }
    }, algorithm)
    expect(result).toEqual({
      supported: browserName === 'chromium',
      samePublicKey: true,
      nobleVerifiesNative: true,
      nativeVerifiesNoble: true,
      rejectsShortSignature: true
    })
  })
}
