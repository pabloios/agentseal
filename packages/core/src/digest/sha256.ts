import { createHash } from 'node:crypto';

/** SHA-256 over raw bytes. Lowercase hex. */
export function sha256Hex(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

export function sha256Text(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Diagnostic normalization only: NFC, CRLF→LF, no BOM (the caller strips it).
 *
 * NEVER use this to verify a lockfile. Normalizing before hashing would let an
 * attack that only adds invisible characters pass the integrity check.
 */
export function normalizeForDigest(text: string): string {
  return text.normalize('NFC').replace(/\r\n?/g, '\n');
}
