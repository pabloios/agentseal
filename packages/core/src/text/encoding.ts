import type { Encoding, LineEndings } from '../types.js';

export interface DecodedText {
  readonly encoding: Encoding;
  readonly bom: boolean;
  /** null when the bytes are not valid text. Never a guess. */
  readonly text: string | null;
  readonly lineEndings: LineEndings;
}

const UTF8_BOM = [0xef, 0xbb, 0xbf] as const;
const UTF16LE_BOM = [0xff, 0xfe] as const;
const UTF16BE_BOM = [0xfe, 0xff] as const;

function startsWith(bytes: Uint8Array, prefix: readonly number[]): boolean {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i += 1) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

/**
 * Decode bytes without ever guessing a legacy encoding.
 *
 * latin-1 is deliberately not attempted: mojibake generates false positives in
 * content rules, and a config file that does not decode is itself a signal.
 */
export function decode(bytes: Uint8Array): DecodedText {
  if (startsWith(bytes, UTF8_BOM)) {
    return decodeAs(bytes.subarray(3), 'utf-8', true);
  }
  if (startsWith(bytes, UTF16LE_BOM)) {
    return decodeAs(bytes.subarray(2), 'utf-16le', true);
  }
  if (startsWith(bytes, UTF16BE_BOM)) {
    return decodeAs(bytes.subarray(2), 'utf-16be', true);
  }
  return decodeAs(bytes, 'utf-8', false);
}

function decodeAs(body: Uint8Array, encoding: Encoding, bom: boolean): DecodedText {
  if (encoding === 'latin-1' || encoding === 'binary') {
    return { encoding: 'binary', bom, text: null, lineEndings: 'none' };
  }
  try {
    const text = new TextDecoder(encoding, { fatal: true }).decode(body);
    return { encoding, bom, text, lineEndings: detectLineEndings(text) };
  } catch {
    return { encoding: 'binary', bom, text: null, lineEndings: 'none' };
  }
}

export function detectLineEndings(text: string): LineEndings {
  let crlf = 0;
  let lf = 0;
  let cr = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charCodeAt(i);
    if (ch === 13) {
      if (text.charCodeAt(i + 1) === 10) {
        crlf += 1;
        i += 1;
      } else {
        cr += 1;
      }
    } else if (ch === 10) {
      lf += 1;
    }
  }
  const kinds = [crlf > 0, lf > 0, cr > 0].filter(Boolean).length;
  if (kinds === 0) return 'none';
  if (kinds > 1) return 'mixed';
  if (crlf > 0) return 'crlf';
  if (lf > 0) return 'lf';
  // Lone CR has no dedicated variant in the contract; it is not LF, so report it
  // as mixed rather than silently claiming a format the file does not use.
  return 'mixed';
}
