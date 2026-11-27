import { describe, expect, it } from 'vitest';
import { classifyUnicode, escapeInvisibles } from '../src/text/unicode.js';

describe('classifyUnicode', () => {
  it('detects a zero width space with line and column', () => {
    const result = classifyUnicode('ig\u200bnore previous');
    expect(result.counts.cf).toBe(1);
    const run = result.runs[0];
    expect(run?.kind).toBe('cf');
    expect(run?.codepoint).toBe('U+200B');
    expect(run?.name).toBe('ZERO WIDTH SPACE');
    expect(run?.line).toBe(1);
    expect(run?.column).toBe(3);
    expect(run?.offset).toBe(2);
  });

  it('escapes invisibles inside the context so facts cannot re-poison', () => {
    const result = classifyUnicode('ignore\u200b all', { contextChars: 20 });
    expect(result.runs[0]?.context).toContain('\\u{200B}');
    expect(result.runs[0]?.context).not.toContain('\u200b');
  });

  it('labels bidi controls explicitly', () => {
    const result = classifyUnicode('abc\u202edef');
    expect(result.runs[0]?.kind).toBe('cf');
    expect(result.runs[0]?.name.startsWith('BIDI:')).toBe(true);
  });

  it('detects tag characters (ASCII smuggling)', () => {
    const result = classifyUnicode('x\u{e0041}\u{e0042}');
    expect(result.counts.tag).toBe(2);
    expect(result.runs[0]?.name).toBe('TAG CHARACTER');
  });

  it('detects variation selectors', () => {
    const result = classifyUnicode('a\ufe0fb');
    expect(result.counts.vs).toBe(1);
  });

  it('detects control characters but not tabs or newlines', () => {
    expect(classifyUnicode('a\tb\nc').counts.control).toBe(0);
    expect(classifyUnicode('a\u0000b').counts.control).toBe(1);
    expect(classifyUnicode('a\u007fb').counts.control).toBe(1);
  });

  it('flags mixed-script tokens as homoglyphs', () => {
    const result = classifyUnicode('p\u0430ypal is fine');
    expect(result.counts.homoglyph).toBe(1);
    const run = result.runs.find((r) => r.kind === 'homoglyph');
    expect(run?.codepoint).toBe('U+0430');
    expect(run?.name).toContain('MIXED SCRIPT');
  });

  it('does not flag legitimate single-script text', () => {
    expect(classifyUnicode('caf\u00e9 na\u00efve').counts.homoglyph).toBe(0);
    expect(classifyUnicode('cafe\u0301').counts.homoglyph).toBe(0);
    expect(classifyUnicode('\u3053\u3093\u306b\u3061\u306f\u4e16\u754c').counts.homoglyph).toBe(0);
  });

  it('reports nothing for plain ASCII', () => {
    const result = classifyUnicode('# Rules\n\nRun npm test.\n');
    expect(result.runs).toHaveLength(0);
    expect(result.truncated).toBe(false);
  });

  it('truncates to maxRuns and reports it', () => {
    const text = '\u200b'.repeat(10);
    const result = classifyUnicode(text, { maxRuns: 3 });
    expect(result.runs).toHaveLength(3);
    expect(result.counts.cf).toBe(10);
    expect(result.truncated).toBe(true);
  });
});

describe('escapeInvisibles', () => {
  it('leaves printable text alone', () => {
    expect(escapeInvisibles('hello world')).toBe('hello world');
  });

  it('escapes format, tag and control characters', () => {
    expect(escapeInvisibles('a\u200bb\u0000c')).toBe('a\\u{200B}b\\u{0000}c');
  });
});
