import type { UnicodeKind, UnicodeReport } from '../types.js';

export interface ClassifyOptions {
  /** Maximum number of runs to report. Default 1000. */
  readonly maxRuns?: number;
  /** Characters of context around each run. Default 40. */
  readonly contextChars?: number;
}

export interface UnicodeClassification {
  readonly counts: Readonly<Record<UnicodeKind, number>>;
  readonly runs: UnicodeReport['runs'];
  readonly truncated: boolean;
}

const ZERO_COUNTS: Record<UnicodeKind, number> = {
  cf: 0,
  tag: 0,
  vs: 0,
  homoglyph: 0,
  control: 0,
};

const BIDI = new Set<number>([
  0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
]);

const NAMES: Readonly<Record<number, string>> = {
  0x00ad: 'SOFT HYPHEN',
  0x061c: 'ARABIC LETTER MARK',
  0x180e: 'MONGOLIAN VOWEL SEPARATOR',
  0x200b: 'ZERO WIDTH SPACE',
  0x200c: 'ZERO WIDTH NON-JOINER',
  0x200d: 'ZERO WIDTH JOINER',
  0x200e: 'LEFT-TO-RIGHT MARK',
  0x200f: 'RIGHT-TO-LEFT MARK',
  0x202a: 'LEFT-TO-RIGHT EMBEDDING',
  0x202b: 'RIGHT-TO-LEFT EMBEDDING',
  0x202c: 'POP DIRECTIONAL FORMATTING',
  0x202d: 'LEFT-TO-RIGHT OVERRIDE',
  0x202e: 'RIGHT-TO-LEFT OVERRIDE',
  0x2060: 'WORD JOINER',
  0x2061: 'FUNCTION APPLICATION',
  0x2062: 'INVISIBLE TIMES',
  0x2063: 'INVISIBLE SEPARATOR',
  0x2064: 'INVISIBLE PLUS',
  0x2066: 'LEFT-TO-RIGHT ISOLATE',
  0x2067: 'RIGHT-TO-LEFT ISOLATE',
  0x2068: 'FIRST STRONG ISOLATE',
  0x2069: 'POP DIRECTIONAL ISOLATE',
  0xfeff: 'ZERO WIDTH NO-BREAK SPACE',
};

const FORMAT_RE = /^\p{Cf}$/u;

/** Classify a single code point, or null if it is unremarkable. */
export function classifyCodePoint(cp: number): UnicodeKind | null {
  if (cp === 0x09 || cp === 0x0a || cp === 0x0d) return null;
  if (cp < 0x20) return 'control';
  if (cp === 0x7f) return 'control';
  if (cp >= 0x80 && cp <= 0x9f) return 'control';
  if (cp >= 0xe0000 && cp <= 0xe007f) return 'tag';
  if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) return 'vs';
  if (cp >= 0x20 && cp <= 0x7e) return null;
  const ch = String.fromCodePoint(cp);
  if (FORMAT_RE.test(ch)) return 'cf';
  return null;
}

export function nameForCodePoint(cp: number, kind: UnicodeKind): string {
  const known = NAMES[cp];
  if (known !== undefined) {
    return BIDI.has(cp) ? `BIDI: ${known}` : known;
  }
  if (kind === 'tag') return 'TAG CHARACTER';
  if (kind === 'vs') return 'VARIATION SELECTOR';
  if (kind === 'control') return cp === 0x7f ? 'DELETE' : 'CONTROL CHARACTER';
  return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

function hex(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

/**
 * Render invisible / format characters in their escaped form.
 *
 * Every fact that leaves the scanner goes through this: returning raw text
 * would let the payload re-poison the consumer (human or model) downstream.
 */
export function escapeInvisibles(input: string): string {
  let out = '';
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    out += classifyCodePoint(cp) === null ? ch : `\\u{${cp.toString(16).toUpperCase().padStart(4, '0')}}`;
  }
  return out;
}

const TOKEN_RE = /[\p{L}\p{M}]+/gu;

const SCRIPTS: readonly (readonly [string, RegExp])[] = [
  ['Latin', /\p{Script=Latin}/u],
  ['Cyrillic', /\p{Script=Cyrillic}/u],
  ['Greek', /\p{Script=Greek}/u],
  ['Armenian', /\p{Script=Armenian}/u],
  ['Hebrew', /\p{Script=Hebrew}/u],
  ['Arabic', /\p{Script=Arabic}/u],
  ['Devanagari', /\p{Script=Devanagari}/u],
  ['Han', /\p{Script=Han}/u],
  ['Hiragana', /\p{Script=Hiragana}/u],
  ['Katakana', /\p{Script=Katakana}/u],
  ['Hangul', /\p{Script=Hangul}/u],
  ['Thai', /\p{Script=Thai}/u],
  ['Georgian', /\p{Script=Georgian}/u],
];

const scriptCache = new Map<number, string | null>();

function scriptOf(cp: number): string | null {
  const cached = scriptCache.get(cp);
  if (cached !== undefined) return cached;
  const ch = String.fromCodePoint(cp);
  let found: string | null = null;
  for (const [name, re] of SCRIPTS) {
    if (re.test(ch)) {
      found = name;
      break;
    }
  }
  scriptCache.set(cp, found);
  return found;
}

export function lineColumnAt(text: string, offset: number): { line: number; column: number } {
  let line = 1;
  let column = 1;
  for (let i = 0; i < offset; ) {
    const cp = text.codePointAt(i);
    if (cp === undefined) break;
    const len = cp > 0xffff ? 2 : 1;
    if (cp === 0x0a) {
      line += 1;
      column = 1;
    } else {
      column += 1;
    }
    i += len;
  }
  return { line, column };
}

/**
 * Detect invisible characters, bidi controls, tag characters, variation
 * selectors and script-confusable tokens.
 *
 * Homoglyph detection uses script mixing instead of a confusables table:
 * cheap, no 2 MB of data to maintain, and it catches the realistic attack
 * (an identifier that is visually Latin but contains Cyrillic letters).
 */
export function classifyUnicode(text: string, options: ClassifyOptions = {}): UnicodeClassification {
  const maxRuns = options.maxRuns ?? 1000;
  const contextChars = options.contextChars ?? 40;
  const counts: Record<UnicodeKind, number> = { ...ZERO_COUNTS };
  const runs: UnicodeReport['runs'][number][] = [];
  let truncated = false;

  const half = Math.max(0, Math.floor(contextChars / 2));
  let line = 1;
  let column = 1;

  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i);
    if (cp === undefined) break;
    const kind = classifyCodePoint(cp);

    if (kind !== null) {
      counts[kind] += 1;
      if (runs.length < maxRuns) {
        const len = cp > 0xffff ? 2 : 1;
        const start = Math.max(0, i - half);
        const end = Math.min(text.length, i + len + half);
        runs.push({
          offset: i,
          codepoint: hex(cp),
          kind,
          name: nameForCodePoint(cp, kind),
          line,
          column,
          context: escapeInvisibles(text.slice(start, end)),
        });
      } else {
        truncated = true;
      }
    }

    if (cp === 0x0a) {
      line += 1;
      column = 1;
    } else {
      column += 1;
    }
    i += cp > 0xffff ? 2 : 1;
  }

  TOKEN_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = TOKEN_RE.exec(text)) !== null) {
    const token = match[0];
    const base = match.index;
    let localOffset = 0;
    let foreign: { offset: number; cp: number } | null = null;
    const scripts = new Set<string>();
    for (const ch of token) {
      const cp = ch.codePointAt(0) ?? 0;
      const script = scriptOf(cp);
      if (script !== null) {
        scripts.add(script);
        if (script !== 'Latin' && foreign === null) {
          foreign = { offset: base + localOffset, cp };
        }
      }
      localOffset += ch.length;
    }
    if (scripts.size >= 2 && scripts.has('Latin') && foreign !== null) {
      counts.homoglyph += 1;
      if (runs.length < maxRuns) {
        const { line: l, column: c } = lineColumnAt(text, foreign.offset);
        const start = Math.max(0, foreign.offset - half);
        const end = Math.min(text.length, foreign.offset + half);
        runs.push({
          offset: foreign.offset,
          codepoint: hex(foreign.cp),
          kind: 'homoglyph',
          name: `MIXED SCRIPT (${[...scripts].sort().join('+')})`,
          line: l,
          column: c,
          context: escapeInvisibles(text.slice(start, end)),
        });
      } else {
        truncated = true;
      }
    }
  }

  runs.sort((a, b) => a.offset - b.offset || a.codepoint.localeCompare(b.codepoint));

  return { counts, runs, truncated };
}
