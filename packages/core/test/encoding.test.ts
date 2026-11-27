import { describe, expect, it } from 'vitest';
import { decode, detectLineEndings } from '../src/text/encoding.js';

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

describe('decode', () => {
  it('decodes plain utf-8', () => {
    const result = decode(utf8('# Rules\nhello\n'));
    expect(result.encoding).toBe('utf-8');
    expect(result.bom).toBe(false);
    expect(result.text).toBe('# Rules\nhello\n');
    expect(result.lineEndings).toBe('lf');
  });

  it('detects and strips the utf-8 BOM', () => {
    const bytes = new Uint8Array([0xef, 0xbb, 0xbf, ...utf8('hi')]);
    const result = decode(bytes);
    expect(result.encoding).toBe('utf-8');
    expect(result.bom).toBe(true);
    expect(result.text).toBe('hi');
  });

  it('decodes utf-16le with BOM', () => {
    const body = Buffer.from('hi', 'utf16le');
    const bytes = new Uint8Array([0xff, 0xfe, ...body]);
    const result = decode(bytes);
    expect(result.encoding).toBe('utf-16le');
    expect(result.bom).toBe(true);
    expect(result.text).toBe('hi');
  });

  it('never guesses a legacy encoding', () => {
    const latin1 = new Uint8Array([0x63, 0x61, 0x66, 0xe9]);
    const result = decode(latin1);
    expect(result.encoding).toBe('binary');
    expect(result.text).toBeNull();
  });

  it('treats invalid utf-8 as binary instead of replacing characters', () => {
    const invalid = new Uint8Array([0xc3, 0x28]);
    expect(decode(invalid).encoding).toBe('binary');
  });

  it('detects mixed line endings', () => {
    expect(detectLineEndings('a\r\nb\nc')).toBe('mixed');
    expect(detectLineEndings('a\r\nb\r\n')).toBe('crlf');
    expect(detectLineEndings('a\rb')).toBe('mixed');
    expect(detectLineEndings('abc')).toBe('none');
  });
});
