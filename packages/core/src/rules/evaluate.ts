import { escapeInvisibles, lineColumnAt } from '../text/unicode.js';
import type {
  Artifact,
  ContextKey,
  Evidence,
  FactBundle,
  InventoryResult,
  RuleEvaluation,
  UnicodeKind,
} from '../types.js';
import type { CompiledPredicate, CompiledRule, JsonPrimitive, JsonTypeName } from './compile.js';

export interface EvaluateOptions {
  /** Evidence items kept per finding. Default 10 (contract §4.3). */
  readonly maxEvidence?: number;
  /** Maximum characters in a text excerpt. Default 160. */
  readonly excerptChars?: number;
}

interface Outcome {
  readonly ok: boolean;
  readonly evidence: readonly Evidence[];
}

const MATCH: Outcome = { ok: true, evidence: [] };
const NO_MATCH: Outcome = { ok: false, evidence: [] };

interface EvalState {
  readonly excerptChars: number;
}

/** Build the fact bundle for one artifact. Pure: no I/O, no clock. */
export function factsFor(
  inventory: Pick<InventoryResult, 'unicode' | 'texts'>,
  artifact: Artifact,
): FactBundle {
  const content = inventory.texts.get(artifact.path) ?? null;
  const unicode = inventory.unicode.find((entry) => entry.path === artifact.path)?.report ?? null;
  const json = content === null ? null : tryParseJson(artifact, content);

  const available = new Set<ContextKey>(['artifact']);
  if (content !== null) available.add('content');
  if (json !== null) available.add('json');
  if (unicode !== null) available.add('unicode');

  return {
    artifact,
    content,
    json,
    unicode,
    ast: null,
    trace: null,
    mcp: null,
    registry: null,
    available,
  };
}

function tryParseJson(artifact: Artifact, content: string): unknown {
  const looksJson =
    artifact.kind === 'hook-config' || artifact.kind === 'mcp' || artifact.path.endsWith('.json');
  if (!looksJson) return null;
  try {
    const parsed: unknown = JSON.parse(content);
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Evaluate one compiled rule against one artifact.
 *
 * Pure and deterministic: the same bundle always yields the same evidence in
 * the same order. No I/O, no clock, no randomness.
 */
export function evaluateRule(
  rule: CompiledRule,
  bundle: FactBundle,
  options: EvaluateOptions = {},
): RuleEvaluation {
  for (const context of rule.rule.requires) {
    if (!bundle.available.has(context)) {
      return {
        ruleId: rule.rule.id,
        matched: false,
        evidence: [],
        skipped: { reason: 'CONTEXT_UNAVAILABLE' },
      };
    }
  }

  const maxEvidence = options.maxEvidence ?? 10;
  const state: EvalState = { excerptChars: options.excerptChars ?? 160 };

  const result = evalPredicate(rule.matcher, bundle, state);
  if (!result.ok) {
    return { ruleId: rule.rule.id, matched: false, evidence: [] };
  }

  if (rule.except !== null && evalPredicate(rule.except, bundle, state).ok) {
    return { ruleId: rule.rule.id, matched: false, evidence: [] };
  }

  if (result.evidence.length > maxEvidence) {
    return {
      ruleId: rule.rule.id,
      matched: true,
      evidence: result.evidence.slice(0, maxEvidence),
      skipped: { reason: 'LIMIT_REACHED' },
    };
  }
  return { ruleId: rule.rule.id, matched: true, evidence: result.evidence };
}

/**
 * Evidence is returned per branch, never accumulated in a shared buffer: an
 * `all` that fails halfway must not leak the evidence it collected, or a later
 * `any` branch would report a match that never happened.
 */
function evalPredicate(
  predicate: CompiledPredicate,
  bundle: FactBundle,
  state: EvalState,
): Outcome {
  switch (predicate.t) {
    case 'all': {
      const evidence: Evidence[] = [];
      for (const item of predicate.items) {
        const result = evalPredicate(item, bundle, state);
        if (!result.ok) return NO_MATCH;
        evidence.push(...result.evidence);
      }
      return { ok: true, evidence };
    }
    case 'any': {
      for (const item of predicate.items) {
        const result = evalPredicate(item, bundle, state);
        if (result.ok) return result;
      }
      return NO_MATCH;
    }
    case 'not':
      return evalPredicate(predicate.item, bundle, state).ok ? NO_MATCH : MATCH;
    case 'path':
      return predicate.matcher.test(bundle.artifact.path) ? pathOutcome(bundle.artifact) : NO_MATCH;
    case 'content': {
      const text = bundle.content;
      if (text === null) return NO_MATCH;
      const index = predicate.matcher.indexOf(text);
      if (index < 0) return NO_MATCH;
      return { ok: true, evidence: [textEvidence(text, index, state.excerptChars)] };
    }
    case 'json':
      return evalJson(predicate, bundle);
    case 'unicode':
      return evalUnicode(predicate.kinds, predicate.minCount, predicate.excludeNames, bundle);
    case 'artifact': {
      const { artifact } = bundle;
      if (predicate.kinds !== null && !predicate.kinds.includes(artifact.kind)) return NO_MATCH;
      if (predicate.providers !== null && !predicate.providers.includes(artifact.provider)) {
        return NO_MATCH;
      }
      if (predicate.encodings !== null && !predicate.encodings.includes(artifact.encoding)) {
        return NO_MATCH;
      }
      if (predicate.sizeGreaterThan !== null && artifact.size <= predicate.sizeGreaterThan) {
        return NO_MATCH;
      }
      return pathOutcome(artifact);
    }
    case 'count':
      // `count` only quantifies `trace`, and the parser rejects anything else.
      // Trace is unavailable until the sandbox engine lands, so rule-level
      // gating removes every such rule before evaluation.
      throw new Error('internal: count predicate evaluated without a trace context');
    case 'unavailable':
      throw new Error(`internal: predicate evaluated without the "${predicate.context}" context`);
  }
}

function pathOutcome(artifact: Artifact): Outcome {
  return {
    ok: true,
    evidence: [{ type: 'text', line: 1, column: 1, excerpt: artifact.path }],
  };
}

function evalJson(
  predicate: Extract<CompiledPredicate, { readonly t: 'json' }>,
  bundle: FactBundle,
): Outcome {
  const resolved = resolvePointer(bundle.json, predicate.pointer);

  if (predicate.exists !== undefined && predicate.exists !== resolved.found) return NO_MATCH;
  if (!resolved.found) {
    // Only an explicit `exists: false` may match an absent pointer. A bare
    // `equals`/`type` on a missing path is not a match: "the file does not
    // mention it" is not the same as "it is set to what we fear".
    if (predicate.exists !== false) return NO_MATCH;
    return {
      ok: true,
      evidence: [
        {
          type: 'text',
          line: 1,
          column: 1,
          excerpt: `(nothing at ${predicate.pointer})`,
        },
      ],
    };
  }

  const value = resolved.value;
  if (predicate.type !== undefined && typeName(value) !== predicate.type) return NO_MATCH;
  if (predicate.contains !== undefined && !containsJson(value, predicate.contains)) {
    return NO_MATCH;
  }
  if (predicate.matches !== null && (typeof value !== 'string' || !predicate.matches.test(value))) {
    return NO_MATCH;
  }
  if (predicate.equals !== undefined && !Object.is(value, predicate.equals)) return NO_MATCH;

  return { ok: true, evidence: [{ type: 'json', pointer: predicate.pointer, value: toPrimitive(value) }] };
}

function containsJson(value: unknown, needle: JsonPrimitive): boolean {
  if (typeof value === 'string') return value.includes(String(needle));
  if (Array.isArray(value)) return value.some((item) => Object.is(item, needle));
  if (value !== null && typeof value === 'object') {
    return Object.values(value).some((item) => Object.is(item, needle));
  }
  return Object.is(value, needle);
}

function typeName(value: unknown): JsonTypeName {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'string') return 'string';
  if (typeof value === 'number') return 'number';
  if (typeof value === 'boolean') return 'boolean';
  return 'object';
}

function toPrimitive(value: unknown): JsonPrimitive {
  if (value === null) return null;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

interface Resolved {
  readonly found: boolean;
  readonly value: unknown;
}

/** RFC 6901 JSON Pointer. Missing tokens return `found: false`, never throw. */
function resolvePointer(document: unknown, pointer: string): Resolved {
  if (document === null || document === undefined) return { found: false, value: undefined };
  if (pointer === '') return { found: true, value: document };

  let current: unknown = document;
  for (const raw of pointer.split('/').slice(1)) {
    const token = raw.replace(/~1/g, '/').replace(/~0/g, '~');
    if (Array.isArray(current)) {
      if (!/^(0|[1-9][0-9]*)$/.test(token)) return { found: false, value: undefined };
      const index = Number.parseInt(token, 10);
      if (index >= current.length) return { found: false, value: undefined };
      current = current[index];
      continue;
    }
    if (current === null || typeof current !== 'object') {
      return { found: false, value: undefined };
    }
    const record = current as Record<string, unknown>;
    if (!Object.prototype.hasOwnProperty.call(record, token)) {
      return { found: false, value: undefined };
    }
    current = record[token];
  }
  return { found: true, value: current };
}

function evalUnicode(
  kinds: readonly UnicodeKind[],
  minCount: number,
  excludeNames: readonly string[],
  bundle: FactBundle,
): Outcome {
  const report = bundle.unicode;
  if (report === null) return NO_MATCH;

  const excluded = new Set(excludeNames);
  const matches = report.runs.filter((run) => kinds.includes(run.kind) && !excluded.has(run.name));

  if (excluded.size === 0 && !report.truncated) {
    // Fast path: the counts are exact when no run was dropped.
    let total = 0;
    for (const kind of kinds) total += report.counts[kind] ?? 0;
    if (total < minCount) return NO_MATCH;
  } else if (matches.length < minCount) {
    return NO_MATCH;
  }

  return {
    ok: true,
    evidence: matches.map((run) => ({
      type: 'unicode' as const,
      offset: run.offset,
      codepoint: run.codepoint,
      kind: run.kind,
      name: run.name,
    })),
  };
}

function textEvidence(text: string, index: number, maxChars: number): Evidence {
  const { line, column } = lineColumnAt(text, index);
  return { type: 'text', line, column, excerpt: excerptAt(text, index, maxChars) };
}

/** The line containing `index`, clipped to `maxChars` around the match. */
export function excerptAt(text: string, index: number, maxChars: number): string {
  const lineStart = text.lastIndexOf('\n', Math.max(0, index - 1)) + 1;
  const newline = text.indexOf('\n', index);
  const lineEnd = newline === -1 ? text.length : newline;
  let line = text.slice(lineStart, lineEnd);
  if (line.endsWith('\r')) line = line.slice(0, -1);

  const column = index - lineStart;
  if (line.length > maxChars) {
    const half = Math.floor(maxChars / 2);
    const from = Math.max(0, Math.min(column - half, line.length - maxChars));
    const to = Math.min(line.length, from + maxChars);
    line = `${from > 0 ? '…' : ''}${line.slice(from, to)}${to < line.length ? '…' : ''}`;
  }
  return escapeInvisibles(line.trim());
}
