/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
// run with `pnpm run build && node util/key-operations.ts`
import { base58 } from '@scure/base'
import * as MldsaMultikey from '../dist/index.js'
import { ALGORITHM } from '../dist/constants.js'
import type { MldsaAlgorithm } from '../dist/index.js'
import { stringToUint8Array } from '../test/node/text-encoder.ts'

// executes common key operations for a single algorithm
async function runKeyOperations(algorithm: MldsaAlgorithm) {
  console.log(`\n=== ${algorithm} ===`)
  const keyPair = await MldsaMultikey.generate({
    algorithm,
    controller: 'did:example:1234'
  })
  console.log('raw key pair:', keyPair)
  const exportedKeyPair = await keyPair.export({
    publicKey: true,
    secretKey: true,
    includeContext: true
  })
  console.log('exported key pair:', exportedKeyPair)
  const signer = keyPair.signer()
  const verifier = keyPair.verifier()
  const rawData = 'key operations test'
  const data = stringToUint8Array(rawData)
  const signature = await signer.sign({ data })
  console.log('signature:', base58.encode(new Uint8Array(signature)))
  const result = await verifier.verify({ data, signature })
  console.log('result:', result)
}

async function main() {
  for (const algorithm of Object.values(ALGORITHM)) {
    await runKeyOperations(algorithm)
  }
}

main()
