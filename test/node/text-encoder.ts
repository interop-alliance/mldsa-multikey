/*
 * Copyright (c) 2023-2026 Digital Bazaar, Inc.
 */
/**
 * Converts data from a string to a Uint8Array. A Uint8Array is returned as is.
 *
 * @param data {string | Uint8Array} The data to convert.
 * @returns {Uint8Array} The data as bytes.
 */
export function stringToUint8Array(data: string | Uint8Array): Uint8Array {
  if (typeof data === 'string') {
    return new TextEncoder().encode(data)
  }
  if (!(data instanceof Uint8Array)) {
    throw new TypeError('"data" must be a string or Uint8Array.')
  }
  return data
}
