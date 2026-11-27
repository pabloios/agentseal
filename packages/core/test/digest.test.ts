import { describe, expect, it } from 'vitest';
import { normalizeForDigest, sha256Hex, sha256Text } from '../src/digest/sha256.js';

describe('sha256', () => {
  it('hashes raw bytes with the known vector', () => {
    expect(sha256Hex(new TextEncoder().encode('abc'))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('hashes text as utf-8', () => {
    expect(sha256Text('abc')).toBe(sha256Hex(new TextEncoder().encode('abc')));
  });

  it('treats CRLF as LF only in the normalized digest', () => {
    const unix = 'line1\nline2\n';
    const windows = 'line1\r\nline2\r\n';
    expect(sha256Text(windows)).not.toBe(sha256Text(unix));
    expect(normalizeForDigest(windows)).toBe(unix);
  });

  it('does not strip invisible characters (that would mask an attack)', () => {
    expect(normalizeForDigest('hel\u200Blo')).toBe('hel\u200Blo');
  });

  it('normalizes to NFC without changing visible text', () => {
    const decomposed = 'cafe\u0301';
    expect(normalizeForDigest(decomposed)).toBe('caf\u00e9');
  });
});
