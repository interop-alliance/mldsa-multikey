/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import { MULTIKEY_CONTEXT_V1_URL, MULTIKEY_TYPE } from './constants.js'
import type { SerializedMultikey } from './types.js'

/**
 * Converts a key pair to Multikey format.
 *
 * @param options {object}
 * @param options.keyPair {SerializedMultikey} The serialized key pair.
 * @returns {Promise<SerializedMultikey>} The key pair as a Multikey.
 */
export async function toMultikey({
  keyPair
}: {
  keyPair: SerializedMultikey
}): Promise<SerializedMultikey> {
  if (keyPair.type !== MULTIKEY_TYPE) {
    throw new TypeError(`Unsupported key type "${keyPair.type}".`)
  }

  return {
    '@context': MULTIKEY_CONTEXT_V1_URL,
    id: keyPair.id,
    type: MULTIKEY_TYPE,
    controller: keyPair.controller,
    publicKeyMultibase: keyPair.publicKeyMultibase,
    secretKeyMultibase: keyPair.secretKeyMultibase
  }
}
