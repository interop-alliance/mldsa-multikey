/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import { MULTIKEY_CONTEXT_V1_URL, MULTIKEY_TYPE } from './constants.js'
import type { KeyDocument } from './types.js'

/**
 * Converts a key pair to Multikey format.
 *
 * @param options {object}
 * @param options.keyPair {KeyDocument} The key document.
 * @returns {Promise<KeyDocument>} The key pair as a Multikey.
 */
export async function toMultikey({
  keyPair
}: {
  keyPair: KeyDocument
}): Promise<KeyDocument> {
  if (keyPair.type !== MULTIKEY_TYPE) {
    throw new TypeError(`Unsupported key type "${keyPair.type}".`)
  }

  return {
    '@context': MULTIKEY_CONTEXT_V1_URL,
    id: keyPair.id,
    type: MULTIKEY_TYPE,
    controller: keyPair.controller,
    revoked: keyPair.revoked,
    publicKeyMultibase: keyPair.publicKeyMultibase,
    secretSeedMultibase: keyPair.secretSeedMultibase
  }
}
