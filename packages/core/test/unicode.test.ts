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

  it.each([
    { label: 'at the start', text: '\u200b', offset: 0, line: 1, column: 1 },
    { label: 'after BMP characters', text: 'ab\u200b', offset: 2, line: 1, column: 3 },
    { label: 'after an astral character', text: '😀\u200b', offset: 2, line: 1, column: 2 },
    { label: 'after CRLF', text: 'a\r\nb\u200b', offset: 4, line: 2, column: 2 },
    { label: 'at the start of a third line', text: 'a\nb\n\u200b', offset: 4, line: 3, column: 1 },
  ])('reports exact positions for a format character $label', ({ text, offset, line, column }) => {
    const run = classifyUnicode(text).runs[0];

    expect(run).toMatchObject({ offset, line, column });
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
    const result = classifyUnicode('a\ufe0fb\u{e0100}');
    expect(result.counts.vs).toBe(2);
    expect(result.runs.every((run) => run.name === 'VARIATION SELECTOR')).toBe(true);
  });

  it('detects control characters but not tabs or newlines', () => {
    expect(classifyUnicode('a\tb\nc').counts.control).toBe(0);
    expect(classifyUnicode('a\u0000b').counts.control).toBe(1);
    expect(classifyUnicode('a\u007fb').counts.control).toBe(1);
  });

  it('detects C1 controls and names unlisted format characters', () => {
    const result = classifyUnicode('\u0085\u206a');

    expect(result.counts.control).toBe(1);
    expect(result.counts.cf).toBe(1);
    expect(result.runs.map((run) => run.name)).toEqual(['CONTROL CHARACTER', 'U+206A']);
  });

  it('flags mixed-script tokens as homoglyphs', () => {
    const result = classifyUnicode('p\u0430ypal is fine');
    expect(result.counts.homoglyph).toBe(1);
    const run = result.runs.find((r) => r.kind === 'homoglyph');
    expect(run?.codepoint).toBe('U+0430');
    expect(run?.name).toContain('MIXED SCRIPT');
  });

  it('tracks a mixed-script character after an astral character and newline', () => {
    const result = classifyUnicode('😀\na\u0430');
    const run = result.runs.find((candidate) => candidate.kind === 'homoglyph');

    expect(run).toMatchObject({ line: 2, column: 2, offset: 4 });
  });

  it('tracks a mixed-script character after an astral character and CRLF', () => {
    const result = classifyUnicode('😀\r\np\u0430ypal');
    const run = result.runs.find((candidate) => candidate.kind === 'homoglyph');

    expect(run).toMatchObject({ line: 2, column: 2, offset: 5 });
  });

  it('marks truncated homoglyph runs while retaining their full count', () => {
    const result = classifyUnicode('a\u0430 '.repeat(5), { maxRuns: 3 });

    expect(result.counts.homoglyph).toBe(5);
    expect(result.runs).toHaveLength(3);
    expect(result.truncated).toBe(true);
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

  it('keeps seeded adversarial and full-range Unicode classifications bounded and deterministic', () => {
    const seeds = [0x200b202e, 0xe0001fe0, 0x1f600043, 0x202e2066];
    const codePoints = [
      0x61, 0x70, 0x0430, 0x03b1, 0x0301, 0x200b, 0x202e, 0x2066, 0xe0041, 0xfe0f, 0xe0100,
      0x0000, 0x0009, 0x000a, 0x000d, 0x007f, 0x0085, 0x4e2d, 0x1f600,
    ];

    for (const seed of seeds) {
      let state = seed;
      const next = (): number => {
        state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
        return state;
      };
      const choose = <T>(values: readonly T[]): T => {
        const value = values[next() % values.length];
        if (value === undefined) {
          throw new Error('Seeded test inputs must not be empty');
        }
        return value;
      };
      const randomScalar = (): number => {
        const codePoint = next() % 0x110000;
        return codePoint >= 0xd800 && codePoint <= 0xdfff ? codePoint + 0x800 : codePoint;
      };

      for (let sample = 0; sample < 32; sample += 1) {
        const length = next() % 96;
        let text = '';
        for (let index = 0; index < length; index += 1) {
          const codePoint = next() % 4 === 0 ? choose(codePoints) : randomScalar();
          text += String.fromCodePoint(codePoint);
        }

        const options = { maxRuns: next() % 24, contextChars: next() % 64 };
        const result = classifyUnicode(text, options);
        const totalRuns = Object.values(result.counts).reduce((total, count) => total + count, 0);

        expect(classifyUnicode(text, options)).toEqual(result);
        expect(result.runs).toHaveLength(Math.min(totalRuns, options.maxRuns));
        expect(result.truncated).toBe(totalRuns > options.maxRuns);

        let previousOffset = -1;
        for (const run of result.runs) {
          expect(run.offset).toBeGreaterThanOrEqual(previousOffset);
          expect(text.codePointAt(run.offset)).toBe(Number.parseInt(run.codepoint.slice(2), 16));
          previousOffset = run.offset;
        }
      }
    }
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
