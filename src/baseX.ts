/*!
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
import {
  base58,
  base64,
  base64nopad,
  base64url as base64urlPadded,
  base64urlnopad,
  hex
} from '@scure/base'

export const base58btc = base58

/**
 * base64url must be RFC 4648 compliant for JWK interop, and JWK uses the
 * unpadded form, hence `base64urlnopad`.
 */
export const base64url = base64urlnopad

/**
 * Maps each supported multibase header character to the decoder of its base.
 */
const MULTIBASE_DECODERS: Record<string, (text: string) => Uint8Array> = {
  f: hex.decode,
  m: base64nopad.decode,
  M: base64.decode,
  u: base64urlnopad.decode,
  U: base64urlPadded.decode,
  z: base58.decode
}

/**
 * Decodes a multibase string. The first character names the base. Supported
 * bases are base16 (`f`), base64 (`m`, `M`), base64url (`u`, `U`) and
 * base58btc (`z`).
 *
 * @param options {object}
 * @param options.multibase {string} The multibase string to decode.
 * @param options.name {string} The property name to use in error messages.
 * @returns {Uint8Array} The decoded bytes.
 */
export function decodeMultibase({
  multibase,
  name
}: {
  multibase: string
  name: string
}): Uint8Array {
  if (typeof multibase !== 'string' || multibase.length === 0) {
    throw new TypeError(`"${name}" must be a multibase-encoded string.`)
  }
  const header = multibase[0] as string
  if (!Object.hasOwn(MULTIBASE_DECODERS, header)) {
    throw new TypeError(
      `"${name}" has unsupported multibase header "${header}".`
    )
  }
  const decode = MULTIBASE_DECODERS[header] as (text: string) => Uint8Array
  try {
    return decode(multibase.slice(1))
  } catch (err) {
    throw new TypeError(`"${name}" is not a valid multibase string.`, {
      cause: err
    })
  }
}
