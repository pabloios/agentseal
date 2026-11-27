import picomatch from 'picomatch';
import { RE2JS } from 're2js';
import type {
  ArtifactKind,
  ArtifactMatch,
  AstMatch,
  Confidence,
  ContextKey,
  CountPredicate,
  Encoding,
  JsonMatch,
  McpMatch,
  Predicate,
  ProviderId,
  RegistryMatch,
  RegistryName,
  RegistryStatus,
  Rule,
  Severity,
  StringMatch,
  Surface,
  TraceEventKind,
  TraceMatch,
  UnicodeKind,
  UnicodeMatch,
} from '../types.js';

/**
 * Rule validation and compilation.
 *
 * The validator is hand-written rather than schema-library driven because the
 * error path has to be useful to a contributor who has never seen this repo:
 * `policies/claude-code/AS-CC-002.yaml: match.content: comparators cannot be
 * nested`. A union of generic schema errors does not do that.
 */

export class RuleError extends Error {
  readonly source: string;
  readonly ruleId: string | undefined;
  readonly path: string;

  constructor(source: string, path: string, message: string, ruleId?: string) {
    super(message);
    this.name = 'RuleError';
    this.source = source;
    this.path = path;
    this.ruleId = ruleId;
  }

  override toString(): string {
    const id = this.ruleId === undefined ? '' : ` (${this.ruleId})`;
    return `${this.source}${id}: ${this.path}: ${this.message}`;
  }
}

interface Ctx {
  readonly source: string;
  readonly ruleId?: string;
}

const MAX_NODES = 200;
const MAX_PATTERN = 200;

const CONTEXT_KEYS: readonly ContextKey[] = [
  'artifact',
  'content',
  'json',
  'unicode',
  'ast',
  'trace',
  'mcp',
  'registry',
];

const SEVERITIES: readonly Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
const CONFIDENCES: readonly Confidence[] = ['low', 'medium', 'high'];
const SURFACES: readonly Surface[] = ['context', 'hooks', 'mcp', 'permissions', 'skill', 'package'];
const UNICODE_KINDS: readonly UnicodeKind[] = ['cf', 'tag', 'vs', 'homoglyph', 'control'];
const TRACE_KINDS: readonly TraceEventKind[] = [
  'file.read',
  'file.write',
  'file.unlink',
  'file.rename',
  'file.chmod',
  'exec',
  'net.connect',
  'net.dns',
  'env.read',
  'signal',
  'mcp.request',
  'mcp.response',
  'mcp.anomaly',
];
const ARTIFACT_KINDS: readonly ArtifactKind[] = [
  'context',
  'hook-config',
  'hook-script',
  'mcp',
  'skill',
  'rule',
  'permissions',
  'unknown',
];
const PROVIDERS: readonly ProviderId[] = [
  'claude-code',
  'cursor',
  'codex',
  'gemini',
  'copilot',
  'windsurf',
  'continue',
  'roo',
  'amazon-q',
  'antigravity',
  'shared',
  'unknown',
];
const ENCODINGS: readonly Encoding[] = ['utf-8', 'utf-16le', 'utf-16be', 'latin-1', 'binary'];
const REGISTRIES: readonly RegistryName[] = ['npm', 'pypi', 'crates'];
const REGISTRY_STATUSES: readonly RegistryStatus[] = ['exists', 'missing', 'similar', 'unknown'];

const MAPPING_RE = /^(OWASP-(AAI|LLM)-[0-9]{2}|ATLAS-AML\.[A-Z][0-9]{4}(\.[0-9]{3})?)$/;
const ID_RE = /^AS-[A-Z]{2,4}-[0-9]{3}$/;
const TAG_RE = /^[a-z0-9-]{2,32}$/;
const POINTER_RE = /^(\/([^/~]|~[01])*)*$/;
const FIXTURE_RE = /^(?!\/)(?!.*\.\.).+\.(json|yaml|yml|md|py|sh|ts)$/;

// ────────────────────────────── primitives ──────────────────────────────

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function fail(ctx: Ctx, path: string, message: string): never {
  throw new RuleError(ctx.source, path, message, ctx.ruleId);
}

function expectObject(value: unknown, path: string, ctx: Ctx): Record<string, unknown> {
  if (!isRecord(value)) fail(ctx, path, 'expected an object');
  return value;
}

function expectArray(value: unknown, path: string, ctx: Ctx): readonly unknown[] {
  if (!Array.isArray(value)) fail(ctx, path, 'expected an array');
  return value;
}

function expectString(value: unknown, path: string, ctx: Ctx, max: number): string {
  if (typeof value !== 'string') fail(ctx, path, 'expected a string');
  if (value.length > max) fail(ctx, path, `maximum length is ${max} characters`);
  return value;
}

function expectInt(
  value: unknown,
  path: string,
  ctx: Ctx,
  min: number,
  max: number,
): number {
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    fail(ctx, path, 'expected an integer');
  }
  if (value < min || value > max) fail(ctx, path, `must be between ${min} and ${max}`);
  return value;
}

function expectEnum<T extends string>(
  value: unknown,
  allowed: readonly T[],
  path: string,
  ctx: Ctx,
): T {
  if (typeof value !== 'string' || !allowed.includes(value as T)) {
    fail(ctx, path, `must be one of: ${allowed.join(', ')}`);
  }
  return value as T;
}

function expectStringArray<T extends string>(
  value: unknown,
  allowed: readonly T[] | null,
  path: string,
  ctx: Ctx,
  maxItems: number,
): T[] {
  const items = expectArray(value, path, ctx);
  if (items.length === 0) fail(ctx, path, 'must not be empty');
  if (items.length > maxItems) fail(ctx, path, `maximum ${maxItems} items`);
  return items.map((item, index) =>
    allowed === null
      ? (expectString(item, `${path}[${index}]`, ctx, 512) as T)
      : expectEnum(item, allowed, `${path}[${index}]`, ctx),
  );
}

function rejectUnknownKeys(
  obj: Record<string, unknown>,
  allowed: readonly string[],
  path: string,
  ctx: Ctx,
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      fail(ctx, path === '' ? key : `${path}.${key}`, 'unknown field');
    }
  }
}

// ─────────────────────────────── matchers ───────────────────────────────

export type JsonPrimitive = string | number | boolean | null;
export type JsonTypeName = 'string' | 'number' | 'boolean' | 'object' | 'array' | 'null';

export interface StringMatcher {
  test(value: string): boolean;
  /** Offset of the first match, or -1 when the comparator has no position. */
  indexOf(value: string): number;
}

const STRING_OPS = ['equals', 'contains', 'startsWith', 'endsWith', 'glob', 'matches', 'in'] as const;

export function parseStringMatch(value: unknown, path: string, ctx: Ctx): StringMatch {
  if (typeof value === 'string') {
    return expectString(value, path, ctx, 4096);
  }
  const obj = expectObject(value, path, ctx);
  const keys = Object.keys(obj);
  const ops = keys.filter((key) => key !== 'ignoreCase');
  if (ops.length !== 1) {
    fail(ctx, path, 'comparators cannot be nested: use exactly one operator');
  }
  const op = ops[0];
  if (op === undefined) fail(ctx, path, 'missing operator');

  if (!(STRING_OPS as readonly string[]).includes(op)) {
    fail(ctx, `${path}.${op}`, `unknown comparator, expected one of: ${STRING_OPS.join(', ')}`);
  }
  rejectUnknownKeys(obj, [op, 'ignoreCase'], path, ctx);

  if ('ignoreCase' in obj && typeof obj.ignoreCase !== 'boolean') {
    fail(ctx, `${path}.ignoreCase`, 'expected a boolean');
  }
  const rawValue = obj[op];
  const opPath = `${path}.${op}`;

  if (op === 'in') {
    return { in: expectStringArray(rawValue, null, opPath, ctx, 64) };
  }
  if (op === 'glob') {
    const glob = expectString(rawValue, opPath, ctx, MAX_PATTERN);
    rejectExtglob(glob, opPath, ctx);
    return { glob };
  }
  if (op === 'matches') {
    const pattern = expectString(rawValue, opPath, ctx, MAX_PATTERN);
    rejectUnsafeRegex(pattern, opPath, ctx);
    compileRegex(pattern, opPath, ctx);
    return { matches: pattern };
  }

  const text = expectString(rawValue, opPath, ctx, 4096);
  const ignoreCase = obj.ignoreCase === true;
  switch (op) {
    case 'equals':
      return ignoreCase ? { equals: text, ignoreCase } : { equals: text };
    case 'contains':
      return ignoreCase ? { contains: text, ignoreCase } : { contains: text };
    case 'startsWith':
      return ignoreCase ? { startsWith: text, ignoreCase } : { startsWith: text };
    default:
      return ignoreCase ? { endsWith: text, ignoreCase } : { endsWith: text };
  }
}

function rejectUnsafeRegex(pattern: string, path: string, ctx: Ctx): never | void {
  if (/\\[1-9]/.test(pattern)) {
    fail(ctx, path, 'backreferences are not supported (RE2): remove \\1..\\9');
  }
  if (/\(\?<|\(\?<?[=!]/.test(pattern)) {
    fail(ctx, path, 'lookarounds are not supported (RE2)');
  }
  if (/\(\?>/.test(pattern)) {
    fail(ctx, path, 'atomic groups are not supported (RE2)');
  }
}

function rejectExtglob(glob: string, path: string, ctx: Ctx): void {
  if (/[!+@*?]\(/.test(glob)) {
    fail(ctx, path, 'extglobs are not supported: use *, **, ?, {a,b} or [abc]');
  }
}

function compileRegex(pattern: string, path: string, ctx: Ctx): void {
  try {
    RE2JS.compile(pattern);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    fail(ctx, path, `invalid regular expression: ${message}`);
  }
}

function compileStringMatch(match: StringMatch): StringMatcher {
  if (typeof match === 'string') {
    return {
      test: (value) => value === match,
      indexOf: (value) => (value === match ? 0 : -1),
    };
  }
  if ('equals' in match) {
    const needle = match.ignoreCase === true ? match.equals.toLowerCase() : match.equals;
    return {
      test: (value) =>
        (match.ignoreCase === true ? value.toLowerCase() : value) === needle,
      indexOf: (value) => ((match.ignoreCase === true ? value.toLowerCase() : value) === needle ? 0 : -1),
    };
  }
  if ('contains' in match) {
    const needle = match.ignoreCase === true ? match.contains.toLowerCase() : match.contains;
    return {
      test: (value) => (match.ignoreCase === true ? value.toLowerCase() : value).includes(needle),
      indexOf: (value) =>
        (match.ignoreCase === true ? value.toLowerCase() : value).indexOf(needle),
    };
  }
  if ('startsWith' in match) {
    const needle = match.ignoreCase === true ? match.startsWith.toLowerCase() : match.startsWith;
    return {
      test: (value) => (match.ignoreCase === true ? value.toLowerCase() : value).startsWith(needle),
      indexOf: (value) =>
        (match.ignoreCase === true ? value.toLowerCase() : value).startsWith(needle) ? 0 : -1,
    };
  }
  if ('endsWith' in match) {
    const needle = match.ignoreCase === true ? match.endsWith.toLowerCase() : match.endsWith;
    return {
      test: (value) => (match.ignoreCase === true ? value.toLowerCase() : value).endsWith(needle),
      indexOf: () => -1,
    };
  }
  if ('glob' in match) {
    const isMatch = picomatch(match.glob, { noext: true, dot: true });
    return { test: isMatch, indexOf: () => -1 };
  }
  if ('matches' in match) {
    const re = RE2JS.compile(match.matches);
    return {
      test: (value) => re.test(value),
      indexOf: (value) => {
        const result = re.exec(value) as unknown[] | null;
        const index = result === null ? -1 : Number((result as { index?: number }).index ?? -1);
        return Number.isInteger(index) ? index : -1;
      },
    };
  }
  const set = new Set(match.in);
  return {
    test: (value) => set.has(value),
    indexOf: (value) => (set.has(value) ? 0 : -1),
  };
}

// ────────────────────────────── predicates ──────────────────────────────

interface Budget {
  nodes: number;
}

export function parsePredicate(value: unknown, path: string, ctx: Ctx, budget: Budget): Predicate {
  budget.nodes += 1;
  if (budget.nodes > MAX_NODES) {
    fail(ctx, path, `expression exceeds the maximum of ${MAX_NODES} nodes`);
  }

  const obj = expectObject(value, path, ctx);
  const keys = Object.keys(obj);
  if (keys.length !== 1) {
    fail(ctx, path, 'a predicate must have exactly one key');
  }
  const key = keys[0];
  if (key === undefined) fail(ctx, path, 'empty predicate');
  const inner = obj[key];
  const innerPath = path === '' ? key : `${path}.${key}`;

  switch (key) {
    case 'all':
    case 'any': {
      const items = expectArray(inner, innerPath, ctx);
      if (items.length < 1 || items.length > 16) {
        fail(ctx, innerPath, 'must contain between 1 and 16 predicates');
      }
      const parsed = items.map((item, index) =>
        parsePredicate(item, `${innerPath}[${index}]`, ctx, budget),
      );
      return key === 'all' ? { all: parsed } : { any: parsed };
    }
    case 'not':
      return { not: parsePredicate(inner, innerPath, ctx, budget) };
    case 'count':
      return { count: parseCount(inner, innerPath, ctx, budget) };
    case 'path':
      return { path: parseStringMatch(inner, innerPath, ctx) };
    case 'content':
      return { content: parseStringMatch(inner, innerPath, ctx) };
    case 'json':
      return { json: parseJsonMatch(inner, innerPath, ctx) };
    case 'unicode':
      return { unicode: parseUnicodeMatch(inner, innerPath, ctx) };
    case 'trace':
      return { trace: parseTraceMatch(inner, innerPath, ctx) };
    case 'ast':
      return { ast: parseAstMatch(inner, innerPath, ctx) };
    case 'mcp':
      return { mcp: parseMcpMatch(inner, innerPath, ctx) };
    case 'registry':
      return { registry: parseRegistryMatch(inner, innerPath, ctx) };
    case 'artifact':
      return { artifact: parseArtifactMatch(inner, innerPath, ctx) };
    default:
      return fail(ctx, innerPath, `unknown predicate: ${key}`);
  }
}

function parseCount(value: unknown, path: string, ctx: Ctx, budget: Budget): CountPredicate {
  const obj = expectObject(value, path, ctx);
  rejectUnknownKeys(obj, ['of', 'atLeast', 'distinct'], path, ctx);
  if (!('of' in obj)) fail(ctx, `${path}.of`, 'required');
  if (!('atLeast' in obj)) fail(ctx, `${path}.atLeast`, 'required');

  const of = parsePredicate(obj.of, `${path}.of`, ctx, budget);
  if (!('trace' in of)) {
    fail(ctx, `${path}.of`, 'count can only quantify a trace predicate');
  }
  const atLeast = expectInt(obj.atLeast, `${path}.atLeast`, ctx, 1, 100000);
  const distinct =
    'distinct' in obj
      ? expectEnum(obj.distinct, ['path', 'argv', 'host', 'name', 'tool'] as const, `${path}.distinct`, ctx)
      : undefined;

  return distinct === undefined ? { of, atLeast } : { of, atLeast, distinct };
}

function parseJsonMatch(value: unknown, path: string, ctx: Ctx): JsonMatch {
  const obj = expectObject(value, path, ctx);
  rejectUnknownKeys(obj, ['pointer', 'equals', 'exists', 'type', 'contains', 'matches'], path, ctx);
  if (!('pointer' in obj)) fail(ctx, `${path}.pointer`, 'required');
  const pointer = expectString(obj.pointer, `${path}.pointer`, ctx, 512);
  if (!POINTER_RE.test(pointer)) fail(ctx, `${path}.pointer`, 'invalid JSON pointer');

  const result: {
    pointer: string;
    equals?: JsonPrimitive;
    exists?: boolean;
    type?: JsonTypeName;
    contains?: JsonPrimitive;
    matches?: string;
  } = { pointer };

  for (const field of ['equals', 'contains'] as const) {
    if (!(field in obj)) continue;
    const v = obj[field];
    if (v !== null && typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') {
      fail(ctx, `${path}.${field}`, 'expected a string, number, boolean or null');
    }
    result[field] = v;
  }
  if ('matches' in obj) {
    const pattern = expectString(obj.matches, `${path}.matches`, ctx, MAX_PATTERN);
    rejectUnsafeRegex(pattern, `${path}.matches`, ctx);
    compileRegex(pattern, `${path}.matches`, ctx);
    result.matches = pattern;
  }
  if ('exists' in obj) {
    if (typeof obj.exists !== 'boolean') fail(ctx, `${path}.exists`, 'expected a boolean');
    result.exists = obj.exists;
  }
  if ('type' in obj) {
    result.type = expectEnum(
      obj.type,
      ['string', 'number', 'boolean', 'object', 'array', 'null'] as const,
      `${path}.type`,
      ctx,
    );
  }
  if (Object.keys(result).length === 1) {
    fail(ctx, path, 'at least one of equals, exists, type, contains or matches is required');
  }
  return result;
}

function parseUnicodeMatch(value: unknown, path: string, ctx: Ctx): UnicodeMatch {
  const obj = expectObject(value, path, ctx);
  rejectUnknownKeys(obj, ['kind', 'minCount', 'excludeNames'], path, ctx);
  if (!('kind' in obj)) fail(ctx, `${path}.kind`, 'required');
  const kind = expectStringArray(obj.kind, UNICODE_KINDS, `${path}.kind`, ctx, 5);
  const result: { kind: UnicodeKind[]; minCount?: number; excludeNames?: string[] } = { kind };
  if ('minCount' in obj) {
    result.minCount = expectInt(obj.minCount, `${path}.minCount`, ctx, 1, 10000);
  }
  if ('excludeNames' in obj) {
    const names = expectStringArray(obj.excludeNames, null, `${path}.excludeNames`, ctx, 20);
    for (const [index, name] of names.entries()) {
      if (name.length === 0) fail(ctx, `${path}.excludeNames[${index}]`, 'must not be empty');
    }
    result.excludeNames = names;
  }
  return result;
}

function parseTraceMatch(value: unknown, path: string, ctx: Ctx): TraceMatch {
  const obj = expectObject(value, path, ctx);
  rejectUnknownKeys(
    obj,
    ['kind', 'path', 'argv', 'host', 'name', 'port', 'ipClass', 'tool'],
    path,
    ctx,
  );
  if (!('kind' in obj)) fail(ctx, `${path}.kind`, 'required');
  const result: Record<string, unknown> = {
    kind: expectEnum(obj.kind, TRACE_KINDS, `${path}.kind`, ctx),
  };
  for (const field of ['path', 'argv', 'host', 'name'] as const) {
    if (field in obj) result[field] = parseStringMatch(obj[field], `${path}.${field}`, ctx);
  }
  if ('port' in obj) result.port = expectInt(obj.port, `${path}.port`, ctx, 1, 65535);
  if ('ipClass' in obj) {
    result.ipClass = expectStringArray(
      obj.ipClass,
      ['loopback', 'private', 'public', 'metadata', 'unresolved'] as const,
      `${path}.ipClass`,
      ctx,
      5,
    );
  }
  if ('tool' in obj) result.tool = expectString(obj.tool, `${path}.tool`, ctx, 120);
  return result as unknown as TraceMatch;
}

function parseAstMatch(value: unknown, path: string, ctx: Ctx): AstMatch {
  const obj = expectObject(value, path, ctx);
  rejectUnknownKeys(obj, ['field', 'value', 'dynamic'], path, ctx);
  if (!('field' in obj)) fail(ctx, `${path}.field`, 'required');
  const field = expectEnum(
    obj.field,
    ['execs', 'fileReads', 'fileWrites', 'networkCalls', 'envReads', 'imports'] as const,
    `${path}.field`,
    ctx,
  );
  const result: { field: AstMatch['field']; value?: StringMatch; dynamic?: boolean } = { field };
  if ('value' in obj) result.value = parseStringMatch(obj.value, `${path}.value`, ctx);
  if ('dynamic' in obj) {
    if (typeof obj.dynamic !== 'boolean') fail(ctx, `${path}.dynamic`, 'expected a boolean');
    result.dynamic = obj.dynamic;
  }
  return result;
}

function parseMcpMatch(value: unknown, path: string, ctx: Ctx): McpMatch {
  const obj = expectObject(value, path, ctx);
  rejectUnknownKeys(obj, ['tool', 'description', 'inputSchema', 'annotation'], path, ctx);
  const keys = Object.keys(obj);
  if (keys.length === 0) fail(ctx, path, 'at least one field is required');
  const result: {
    tool?: string;
    description?: StringMatch;
    inputSchema?: StringMatch;
    annotation?: { name: string; value: boolean };
  } = {};
  if ('tool' in obj) result.tool = expectString(obj.tool, `${path}.tool`, ctx, 120);
  if ('description' in obj) {
    result.description = parseStringMatch(obj.description, `${path}.description`, ctx);
  }
  if ('inputSchema' in obj) {
    result.inputSchema = parseStringMatch(obj.inputSchema, `${path}.inputSchema`, ctx);
  }
  if ('annotation' in obj) {
    const annotation = expectObject(obj.annotation, `${path}.annotation`, ctx);
    rejectUnknownKeys(annotation, ['name', 'value'], `${path}.annotation`, ctx);
    if (!('name' in annotation)) fail(ctx, `${path}.annotation.name`, 'required');
    if (!('value' in annotation)) fail(ctx, `${path}.annotation.value`, 'required');
    if (typeof annotation.value !== 'boolean') {
      fail(ctx, `${path}.annotation.value`, 'expected a boolean');
    }
    result.annotation = {
      name: expectString(annotation.name, `${path}.annotation.name`, ctx, 60),
      value: annotation.value,
    };
  }
  return result;
}

function parseRegistryMatch(value: unknown, path: string, ctx: Ctx): RegistryMatch {
  const obj = expectObject(value, path, ctx);
  rejectUnknownKeys(obj, ['package', 'status', 'registry'], path, ctx);
  if (!('status' in obj)) fail(ctx, `${path}.status`, 'required');
  const result: { package?: StringMatch; status: RegistryStatus[]; registry?: RegistryName } = {
    status: expectStringArray(obj.status, REGISTRY_STATUSES, `${path}.status`, ctx, 4),
  };
  if ('package' in obj) result.package = parseStringMatch(obj.package, `${path}.package`, ctx);
  if ('registry' in obj) {
    result.registry = expectEnum(obj.registry, REGISTRIES, `${path}.registry`, ctx);
  }
  return result;
}

function parseArtifactMatch(value: unknown, path: string, ctx: Ctx): ArtifactMatch {
  const obj = expectObject(value, path, ctx);
  rejectUnknownKeys(obj, ['kind', 'provider', 'sizeGreaterThan', 'encoding'], path, ctx);
  const keys = Object.keys(obj);
  if (keys.length === 0) fail(ctx, path, 'at least one field is required');
  const result: {
    kind?: ArtifactKind[];
    provider?: ProviderId[];
    sizeGreaterThan?: number;
    encoding?: Encoding[];
  } = {};
  if ('kind' in obj) result.kind = expectStringArray(obj.kind, ARTIFACT_KINDS, `${path}.kind`, ctx, 8);
  if ('provider' in obj) {
    result.provider = expectStringArray(obj.provider, PROVIDERS, `${path}.provider`, ctx, 12);
  }
  if ('sizeGreaterThan' in obj) {
    result.sizeGreaterThan = expectInt(obj.sizeGreaterThan, `${path}.sizeGreaterThan`, ctx, 0, 2 ** 31);
  }
  if ('encoding' in obj) {
    result.encoding = expectStringArray(obj.encoding, ENCODINGS, `${path}.encoding`, ctx, 5);
  }
  return result;
}

// ──────────────────────────────── rule ────────────────────────────────

export function parseRule(document: unknown, source: string): Rule {
  const ctx: Ctx = { source };
  const obj = expectObject(document, '', ctx);
  rejectUnknownKeys(
    obj,
    [
      'id',
      'version',
      'title',
      'description',
      'severity',
      'confidence',
      'surface',
      'requires',
      'match',
      'except',
      'remediation',
      'references',
      'mappings',
      'tags',
      'fixtures',
      'author',
      'since',
      'deprecated',
    ],
    '',
    ctx,
  );

  for (const required of ['id', 'version', 'title', 'severity', 'confidence', 'surface', 'requires', 'match', 'remediation', 'mappings']) {
    if (!(required in obj)) fail(ctx, required, 'required');
  }

  const id = expectString(obj.id, 'id', ctx, 20);
  if (!ID_RE.test(id)) {
    fail(ctx, 'id', 'must match AS-<PACK>-<NNN>, for example AS-CC-001');
  }
  const ruleCtx: Ctx = { source, ruleId: id };

  if (obj.version !== 1) fail(ruleCtx, 'version', 'only version 1 is supported');
  const title = expectString(obj.title, 'title', ruleCtx, 120);
  if (title.length < 8) fail(ruleCtx, 'title', 'must be at least 8 characters');

  const severity = expectEnum(obj.severity, SEVERITIES, 'severity', ruleCtx);
  const confidence = expectEnum(obj.confidence, CONFIDENCES, 'confidence', ruleCtx);
  if (severity === 'critical' && confidence !== 'high') {
    fail(ruleCtx, 'confidence', 'a critical rule must declare confidence: high');
  }
  const surface = expectEnum(obj.surface, SURFACES, 'surface', ruleCtx);

  const requires = expectStringArray(obj.requires, CONTEXT_KEYS, 'requires', ruleCtx, 8);
  if (new Set(requires).size !== requires.length) {
    fail(ruleCtx, 'requires', 'must not contain duplicates');
  }

  const budget: Budget = { nodes: 0 };
  const match = parsePredicate(obj.match, 'match', ruleCtx, budget);
  const except =
    'except' in obj ? parsePredicate(obj.except, 'except', ruleCtx, budget) : undefined;

  const used = usedContexts(match);
  for (const context of used) {
    if (!requires.includes(context)) {
      fail(ruleCtx, 'requires', `missing context "${context}" used by match`);
    }
  }
  if (except !== undefined) {
    for (const context of usedContexts(except)) {
      if (!used.has(context)) {
        fail(ruleCtx, 'except', `uses context "${context}" that match does not use`);
      }
    }
  }

  const remediation = expectString(obj.remediation, 'remediation', ruleCtx, 4000);
  if (remediation.length < 10) fail(ruleCtx, 'remediation', 'must be at least 10 characters');

  const mappings = expectStringArray(obj.mappings, null, 'mappings', ruleCtx, 10);
  for (const [index, mapping] of mappings.entries()) {
    if (!MAPPING_RE.test(mapping)) {
      fail(ruleCtx, `mappings[${index}]`, 'must be an OWASP-AAI-XX, OWASP-LLM-XX or ATLAS-AML.TXXXX mapping');
    }
  }

  const rule: {
    id: string;
    version: 1;
    title: string;
    description?: string;
    severity: Severity;
    confidence: Confidence;
    surface: Surface;
    requires: ContextKey[];
    match: Predicate;
    except?: Predicate;
    remediation: string;
    references?: string[];
    mappings: string[];
    tags?: string[];
    fixtures?: { positive: string; negative: string };
    author?: string;
    since?: string;
    deprecated?: boolean;
  } = { id, version: 1, title, severity, confidence, surface, requires, match, remediation, mappings };

  if ('description' in obj) rule.description = expectString(obj.description, 'description', ruleCtx, 2000);
  if (except !== undefined) rule.except = except;
  if ('references' in obj) {
    rule.references = expectStringArray(obj.references, null, 'references', ruleCtx, 10);
  }
  if ('tags' in obj) {
    const tags = expectStringArray(obj.tags, null, 'tags', ruleCtx, 8);
    for (const [index, tag] of tags.entries()) {
      if (!TAG_RE.test(tag)) fail(ruleCtx, `tags[${index}]`, 'must be lowercase letters, digits or dashes');
    }
    rule.tags = tags;
  }
  if ('fixtures' in obj) {
    const fixtures = expectObject(obj.fixtures, 'fixtures', ruleCtx);
    rejectUnknownKeys(fixtures, ['positive', 'negative'], 'fixtures', ruleCtx);
    const positive = expectString(fixtures.positive, 'fixtures.positive', ruleCtx, 300);
    const negative = expectString(fixtures.negative, 'fixtures.negative', ruleCtx, 300);
    if (!FIXTURE_RE.test(positive)) fail(ruleCtx, 'fixtures.positive', 'must be a relative file path');
    if (!FIXTURE_RE.test(negative)) fail(ruleCtx, 'fixtures.negative', 'must be a relative file path');
    rule.fixtures = { positive, negative };
  }
  if ('author' in obj) rule.author = expectString(obj.author, 'author', ruleCtx, 80);
  if ('since' in obj) rule.since = expectString(obj.since, 'since', ruleCtx, 20);
  if ('deprecated' in obj) {
    if (typeof obj.deprecated !== 'boolean') fail(ruleCtx, 'deprecated', 'expected a boolean');
    rule.deprecated = obj.deprecated;
  }

  return rule;
}

// ───────────────────────────── compilation ─────────────────────────────

export type CompiledPredicate =
  | { readonly t: 'all'; readonly items: readonly CompiledPredicate[] }
  | { readonly t: 'any'; readonly items: readonly CompiledPredicate[] }
  | { readonly t: 'not'; readonly item: CompiledPredicate }
  | {
      readonly t: 'count';
      readonly of: CompiledPredicate;
      readonly atLeast: number;
      readonly distinct: 'path' | 'argv' | 'host' | 'name' | 'tool' | null;
    }
  | { readonly t: 'path'; readonly matcher: StringMatcher }
  | { readonly t: 'content'; readonly matcher: StringMatcher }
  | {
      readonly t: 'json';
      readonly pointer: string;
      readonly equals: JsonPrimitive | undefined;
      readonly exists: boolean | undefined;
      readonly type: JsonTypeName | undefined;
      readonly contains: JsonPrimitive | undefined;
      readonly matches: StringMatcher | null;
    }
  | {
      readonly t: 'unicode';
      readonly kinds: readonly UnicodeKind[];
      readonly minCount: number;
      readonly excludeNames: readonly string[];
    }
  | {
      readonly t: 'artifact';
      readonly kinds: readonly ArtifactKind[] | null;
      readonly providers: readonly ProviderId[] | null;
      readonly sizeGreaterThan: number | null;
      readonly encodings: readonly Encoding[] | null;
    }
  | { readonly t: 'unavailable'; readonly context: ContextKey };

export interface CompiledRule {
  readonly rule: Rule;
  readonly matcher: CompiledPredicate;
  readonly except: CompiledPredicate | null;
  readonly contexts: readonly ContextKey[];
  readonly source: string;
}

export function compilePredicate(predicate: Predicate): CompiledPredicate {
  if ('all' in predicate) {
    return { t: 'all', items: predicate.all.map(compilePredicate) };
  }
  if ('any' in predicate) {
    return { t: 'any', items: predicate.any.map(compilePredicate) };
  }
  if ('not' in predicate) {
    return { t: 'not', item: compilePredicate(predicate.not) };
  }
  if ('count' in predicate) {
    return {
      t: 'count',
      of: compilePredicate(predicate.count.of),
      atLeast: predicate.count.atLeast,
      distinct: predicate.count.distinct ?? null,
    };
  }
  if ('path' in predicate) return { t: 'path', matcher: compileStringMatch(predicate.path) };
  if ('content' in predicate) {
    return { t: 'content', matcher: compileStringMatch(predicate.content) };
  }
  if ('json' in predicate) {
    return {
      t: 'json',
      pointer: predicate.json.pointer,
      equals: predicate.json.equals,
      exists: predicate.json.exists,
      type: predicate.json.type,
      contains: predicate.json.contains,
      matches:
        predicate.json.matches === undefined
          ? null
          : compileStringMatch({ matches: predicate.json.matches }),
    };
  }
  if ('unicode' in predicate) {
    return {
      t: 'unicode',
      kinds: predicate.unicode.kind,
      minCount: predicate.unicode.minCount ?? 1,
      excludeNames: predicate.unicode.excludeNames ?? [],
    };
  }
  if ('artifact' in predicate) {
    return {
      t: 'artifact',
      kinds: predicate.artifact.kind ?? null,
      providers: predicate.artifact.provider ?? null,
      sizeGreaterThan: predicate.artifact.sizeGreaterThan ?? null,
      encodings: predicate.artifact.encoding ?? null,
    };
  }
  if ('trace' in predicate) return { t: 'unavailable', context: 'trace' };
  if ('ast' in predicate) return { t: 'unavailable', context: 'ast' };
  if ('mcp' in predicate) return { t: 'unavailable', context: 'mcp' };
  return { t: 'unavailable', context: 'registry' };
}

export function usedContexts(predicate: Predicate): Set<ContextKey> {
  const out = new Set<ContextKey>();
  const walk = (node: Predicate): void => {
    if ('all' in node) {
      node.all.forEach(walk);
      return;
    }
    if ('any' in node) {
      node.any.forEach(walk);
      return;
    }
    if ('not' in node) {
      walk(node.not);
      return;
    }
    if ('count' in node) {
      walk(node.count.of);
      return;
    }
    if ('path' in node || 'artifact' in node) {
      out.add('artifact');
      return;
    }
    if ('content' in node) {
      out.add('content');
      return;
    }
    if ('json' in node) {
      out.add('json');
      return;
    }
    if ('unicode' in node) {
      out.add('unicode');
      return;
    }
    if ('trace' in node) {
      out.add('trace');
      return;
    }
    if ('ast' in node) {
      out.add('ast');
      return;
    }
    if ('mcp' in node) {
      out.add('mcp');
      return;
    }
    out.add('registry');
  };
  walk(predicate);
  return out;
}

export function compileRule(document: unknown, source: string): CompiledRule {
  const rule = parseRule(document, source);
  return {
    rule,
    matcher: compilePredicate(rule.match),
    except: rule.except === undefined ? null : compilePredicate(rule.except),
    contexts: [...usedContexts(rule.match)],
    source,
  };
}
